import SwiftUI
import UIKit
import Foundation
import MachO
import Darwin
import os
import Security
import CryptoKit
import Network
import Metal
import CoreVideo
import CoreMedia
import AVFoundation
import AVKit
import WebKit
import UniformTypeIdentifiers
import ZIPFoundation

// =============================================================================
// MARK: - NATIVE NON-FREEZING DOCUMENT PICKER (UIKit asCopy: true)
// =============================================================================

struct NativeDocumentPicker: UIViewControllerRepresentable {
    let contentTypes: [UTType]
    let onPicked: (URL) -> Void
    let onError: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: contentTypes, asCopy: true)
        picker.delegate = context.coordinator
        picker.allowsMultipleSelection = false
        picker.shouldShowFileExtensions = true
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let parent: NativeDocumentPicker
        init(parent: NativeDocumentPicker) { self.parent = parent }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            guard let pickedURL = urls.first else {
                parent.dismiss()
                return
            }
            let ext = pickedURL.pathExtension
            let ownedName = "import_\(UUID().uuidString)" + (ext.isEmpty ? "" : ".\(ext)")
            let ownedURL = FileManager.default.temporaryDirectory.appendingPathComponent(ownedName)
            do {
                if FileManager.default.fileExists(atPath: ownedURL.path) {
                    try FileManager.default.removeItem(at: ownedURL)
                }
                try FileManager.default.moveItem(at: pickedURL, to: ownedURL)
                parent.dismiss()
                parent.onPicked(ownedURL)
            } catch {
                do {
                    try FileManager.default.copyItem(at: pickedURL, to: ownedURL)
                    parent.dismiss()
                    parent.onPicked(ownedURL)
                } catch {
                    parent.dismiss()
                    parent.onError("Không thể đọc tệp đã chọn: \(error.localizedDescription)")
                }
            }
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            parent.dismiss()
        }
    }
}

// =============================================================================
// MARK: - MODULE 1: MODELS, KEYCHAIN VAULT, PAIRING PARSER, BONJOUR & TELEMETRY
// =============================================================================

enum AppTab: Hashable {
    case stage
    case apps
    case afk
    case settings
    case search
}

enum MemoryPressureTier: String, Codable, Sendable {
    case green = "GREEN"
    case yellow = "YELLOW"
    case red = "RED"

    var color: Color {
        switch self {
        case .green: return .green
        case .yellow: return .orange
        case .red: return .red
        }
    }
}

enum ThermalLevel: String, Codable, Sendable {
    case nominal = "Nominal"
    case fair = "Fair"
    case serious = "Serious"
    case critical = "Critical"

    init(state: ProcessInfo.ThermalState) {
        switch state {
        case .nominal: self = .nominal
        case .fair: self = .fair
        case .serious: self = .serious
        case .critical: self = .critical
        @unknown default: self = .nominal
        }
    }

    var color: Color {
        switch self {
        case .nominal: return .green
        case .fair: return .mint
        case .serious: return .orange
        case .critical: return .red
        }
    }
}

struct MemoryMetrics: Codable, Sendable, Hashable {
    let availableBytes: UInt64
    let physFootprintBytes: UInt64
    let internalBytes: UInt64
    let compressedBytes: UInt64
    let virtualBytes: UInt64

    var availableMB: Double { Double(availableBytes) / 1_048_576.0 }
    var footprintMB: Double { Double(physFootprintBytes) / 1_048_576.0 }
}

struct PairingProfile: Codable, Identifiable, Hashable, Sendable {
    let id: UUID
    var label: String
    let udid: String
    let hostID: String
    let systemBUID: String
    let wifiMAC: String
    let hasEscrowBag: Bool
    let hostCertSubject: String
    let hostCertSHA256: String
    let deviceCertSubject: String
    let deviceCertSHA256: String
    let rootCertPresent: Bool
    let privateKeyFormat: String
    let rawPlistBytes: Int
    let importedAt: Date
}

struct DiscoveredPairingService: Identifiable, Hashable, Sendable {
    var id: String { "\(name)|\(type)|\(domain)" }
    let name: String
    let type: String
    let domain: String
}

struct TunnelEndpointConfig: Codable, Hashable, Sendable {
    var host: String
    var port: UInt16
    var useTLS: Bool
    var presetName: String

    static let presets: [TunnelEndpointConfig] = [
        TunnelEndpointConfig(host: "127.0.0.1", port: 62078, useTLS: false, presetName: "LocalDevVPN IPv4"),
        TunnelEndpointConfig(host: "::1", port: 62078, useTLS: false, presetName: "Loopback IPv6"),
        TunnelEndpointConfig(host: "127.0.0.1", port: 49152, useTLS: false, presetName: "RSD Local Proxy")
    ]
}

enum TunnelProbeState: Equatable, Sendable {
    case idle
    case probing
    case connected(rttMs: Double, checkedAt: Date)
    case failed(reason: String, checkedAt: Date)

    var badgeText: String {
        switch self {
        case .idle: return "IDLE"
        case .probing: return "PROBE"
        case .connected(let rtt, _): return String(format: "%.0fms", rtt)
        case .failed: return "OFFLINE"
        }
    }

    var color: Color {
        switch self {
        case .idle: return .secondary
        case .probing: return .yellow
        case .connected: return .green
        case .failed: return .red
        }
    }
}

struct SystemTelemetrySnapshot: Sendable {
    let memory: MemoryMetrics
    let pressureTier: MemoryPressureTier
    let thermal: ThermalLevel
    let batteryLevel: Float
    let isCharging: Bool
    let tunnelState: TunnelProbeState
    let timestamp: Date
}

struct MachOSegmentSummary: Codable, Hashable, Sendable, Identifiable {
    var id: String { name }
    let name: String
    let vmSize: UInt64
    let fileSize: UInt64
    let sectionCount: UInt32
}

struct MachOInspectionReport: Codable, Hashable, Sendable {
    let binaryPath: String
    let isFatUniversal: Bool
    let extractedArch: String
    let fileTypeName: String
    let uuidString: String
    let minOS: String
    let sdkVersion: String
    let isEncrypted: Bool
    let hasCodeSignature: Bool
    let hasEntryPoint: Bool
    let binarySizeBytes: Int
    let segments: [MachOSegmentSummary]
    let linkedDylibs: [String]
    let rpaths: [String]
    let objcClassSample: [String]
    let totalObjcClassCount: Int
}

struct InstalledIPAApp: Codable, Identifiable, Hashable, Sendable {
    let id: UUID
    let bundleID: String
    let displayName: String
    let version: String
    let executableName: String
    let workspaceDirName: String
    let appBundleRelPath: String
    let iconRelPath: String?
    let totalSizeBytes: Int64
    let installedAt: Date
    let machOReport: MachOInspectionReport
}

enum WindowContentKind: Codable, Hashable, Sendable {
    case appWorkspace(appID: UUID)
    case webStage(urlString: String, title: String)
}

enum StageLayoutPreset: String, CaseIterable, Identifiable, Sendable {
    case cascade = "Cascade"
    case split1x2 = "1x2"
    case quad2x2 = "2x2"
    case focusStrip = "Focus"
    var id: String { rawValue }
}

enum PiPLayoutMode: UInt32, CaseIterable, Identifiable, Codable, Sendable {
    case single = 0
    case split1x2 = 1
    case grid2x2 = 2
    var id: UInt32 { rawValue }

    var label: String {
        switch self {
        case .single: return "1x1"
        case .split1x2: return "1x2"
        case .grid2x2: return "2x2"
        }
    }
}

struct WindowSessionState: Identifiable, Equatable, Sendable {
    let id: UUID
    var title: String
    var content: WindowContentKind
    var frame: CGRect
    var restoredFrame: CGRect?
    var zIndex: Int
    var isPinned: Bool = false
    var isMinimized: Bool = false
    var isMuted: Bool = false
    var isFrozen: Bool = false
    var isMaximized: Bool = false
    var effectiveFPS: Int = 30
    var lastInteractionAt: Date = Date()
}

struct SavedWindowGeometry: Codable, Sendable {
    let key: String
    let x: CGFloat
    let y: CGFloat
    let width: CGFloat
    let height: CGFloat
    let isPinned: Bool
}

struct AFKProfile: Codable, Hashable, Sendable {
    var keepAliveAudioEnabled: Bool = true
    var backgroundTargetFPS: Int = 3
    var autoFreezeOnRedRAM: Bool = true
    var blackoutOLEDEnabled: Bool = false
    var pipResolutionScale: Double = 0.75
    var pipTargetFPS: Int = 10
    var pipLayoutMode: PiPLayoutMode = .grid2x2
}

enum StageLogSubsystem: String, CaseIterable, Codable, Sendable {
    case system = "SYS"
    case pairing = "PAIR"
    case tunnel = "TUN"
    case workspace = "APP"
    case stage = "STAGE"
    case pip = "PIP"
    case afk = "AFK"
}

enum StageLogSeverity: String, CaseIterable, Codable, Sendable {
    case info = "INFO"
    case warn = "WARN"
    case error = "ERR"

    var color: Color {
        switch self {
        case .info: return .blue
        case .warn: return .orange
        case .error: return .red
        }
    }
}

struct StageLogEntry: Identifiable, Sendable {
    let id = UUID()
    let timestamp: Date
    let subsystem: StageLogSubsystem
    let severity: StageLogSeverity
    let message: String
}

enum AetherError: LocalizedError {
    case keychainFailure(OSStatus)
    case invalidPairingPlist(String)
    case invalidCertificate(String)
    case invalidMachO(String)
    case ipaExtractionFailed(String)
    case maxWindowsReached

    var errorDescription: String? {
        switch self {
        case .keychainFailure(let s): return "Keychain OSStatus \(s)"
        case .invalidPairingPlist(let m): return "Pairing Plist không hợp lệ: \(m)"
        case .invalidCertificate(let m): return "Chứng chỉ X.509 lỗi: \(m)"
        case .invalidMachO(let m): return "Gói ứng dụng không hợp lệ: \(m)"
        case .ipaExtractionFailed(let m): return "Giải nén IPA lỗi: \(m)"
        case .maxWindowsReached: return "Đã đạt tối đa 4 cửa sổ song song."
        }
    }
}

// MARK: Icon Dominant Color Extractor (LiveContainer-Style Card Tinting)

extension UIImage {
    func dominantCardPalette() -> (card: Color, button: Color) {
        guard let cgImg = self.cgImage else {
            return (Color(white: 0.24), Color(white: 0.42))
        }
        var pixel = [UInt8](repeating: 0, count: 4)
        let cs = CGColorSpaceCreateDeviceRGB()
        guard let ctx = CGContext(
            data: &pixel, width: 1, height: 1, bitsPerComponent: 8, bytesPerRow: 4,
            space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else {
            return (Color(white: 0.24), Color(white: 0.42))
        }
        ctx.interpolationQuality = .low
        ctx.draw(cgImg, in: CGRect(x: 0, y: 0, width: 1, height: 1))
        let base = UIColor(
            red: CGFloat(pixel[0]) / 255.0,
            green: CGFloat(pixel[1]) / 255.0,
            blue: CGFloat(pixel[2]) / 255.0,
            alpha: 1.0
        )
        var h: CGFloat = 0, s: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
        base.getHue(&h, saturation: &s, brightness: &b, alpha: &a)

        if s < 0.12 {
            return (Color(white: 0.34), Color(white: 0.56))
        }
        let cardColor = Color(hue: Double(h), saturation: Double(min(s, 0.78)), brightness: Double(max(0.26, min(b * 0.55, 0.46))))
        let btnColor = Color(hue: Double(h), saturation: Double(min(s, 0.65)), brightness: Double(max(0.48, min(b * 0.85, 0.72))))
        return (cardColor, btnColor)
    }
}

// MARK: Keychain Vault

enum KeychainVault {
    private static let service = "com.aetherstage.vault"

    static func save(data: Data, account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw AetherError.keychainFailure(status) }
    }

    static func read(account: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var ref: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &ref)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw AetherError.keychainFailure(status) }
        return ref as? Data
    }

    static func delete(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }
}

// MARK: Pairing File Parser

enum PairingFileParser {
    static func parse(data: Data, defaultLabel: String) throws -> PairingProfile {
        var format = PropertyListSerialization.PropertyListFormat.xml
        let rawObj: Any
        do {
            rawObj = try PropertyListSerialization.propertyList(from: data, options: [], format: &format)
        } catch {
            throw AetherError.invalidPairingPlist(error.localizedDescription)
        }
        guard let dict = rawObj as? [String: Any] else {
            throw AetherError.invalidPairingPlist("Root object phải là Dictionary.")
        }

        let udid = (dict["UDID"] as? String) ?? (dict["UniqueDeviceID"] as? String) ?? ""
        let hostID = (dict["HostID"] as? String) ?? ""
        let systemBUID = (dict["SystemBUID"] as? String) ?? ""
        let wifiMAC = (dict["WiFiMACAddress"] as? String) ?? "N/A"
        let hasEscrow = dict["EscrowBag"] != nil

        guard !udid.isEmpty else { throw AetherError.invalidPairingPlist("Thiếu khóa UDID.") }
        guard !hostID.isEmpty else { throw AetherError.invalidPairingPlist("Thiếu khóa HostID.") }
        guard let hostCertRaw = extractData(from: dict["HostCertificate"]) else {
            throw AetherError.invalidPairingPlist("Thiếu HostCertificate.")
        }
        guard let deviceCertRaw = extractData(from: dict["DeviceCertificate"]) else {
            throw AetherError.invalidPairingPlist("Thiếu DeviceCertificate.")
        }
        guard let hostKeyRaw = extractData(from: dict["HostPrivateKey"]) else {
            throw AetherError.invalidPairingPlist("Thiếu HostPrivateKey.")
        }

        let hostCert = try verifyCertificate(raw: hostCertRaw, label: "HostCertificate")
        let deviceCert = try verifyCertificate(raw: deviceCertRaw, label: "DeviceCertificate")
        let keyFormat = detectPrivateKeyFormat(hostKeyRaw)
        let rootPresent = extractData(from: dict["RootCertificate"]) != nil

        return PairingProfile(
            id: UUID(),
            label: defaultLabel.isEmpty ? "Device \(udid.prefix(8))" : defaultLabel,
            udid: udid,
            hostID: hostID,
            systemBUID: systemBUID.isEmpty ? "N/A" : systemBUID,
            wifiMAC: wifiMAC,
            hasEscrowBag: hasEscrow,
            hostCertSubject: hostCert.subject,
            hostCertSHA256: hostCert.sha256,
            deviceCertSubject: deviceCert.subject,
            deviceCertSHA256: deviceCert.sha256,
            rootCertPresent: rootPresent,
            privateKeyFormat: keyFormat,
            rawPlistBytes: data.count,
            importedAt: Date()
        )
    }

    private static func extractData(from value: Any?) -> Data? {
        if let d = value as? Data { return d }
        if let s = value as? String { return s.data(using: .utf8) }
        return nil
    }

    private static func decodePEMOrDER(_ raw: Data) -> Data? {
        if let text = String(data: raw, encoding: .utf8), text.contains("-----BEGIN") {
            let lines = text.components(separatedBy: .newlines).filter {
                !$0.hasPrefix("-----BEGIN") && !$0.hasPrefix("-----END") && !$0.trimmingCharacters(in: .whitespaces).isEmpty
            }
            return Data(base64Encoded: lines.joined(), options: [.ignoreUnknownCharacters])
        }
        return raw
    }

    private static func verifyCertificate(raw: Data, label: String) throws -> (subject: String, sha256: String) {
        guard let der = decodePEMOrDER(raw), !der.isEmpty else {
            throw AetherError.invalidCertificate("\(label): không thể giải mã PEM/DER.")
        }
        guard let cert = SecCertificateCreateWithData(nil, der as CFData) else {
            throw AetherError.invalidCertificate("\(label): cấu trúc X.509 DER không hợp lệ.")
        }
        let subject = (SecCertificateCopySubjectSummary(cert) as String?) ?? "Unknown Subject"
        let digest = SHA256.hash(data: der)
        let hex = digest.map { String(format: "%02X", $0) }.joined(separator: ":")
        return (subject, hex)
    }

    private static func detectPrivateKeyFormat(_ raw: Data) -> String {
        guard let text = String(data: raw, encoding: .utf8) else { return "DER Binary" }
        if text.contains("BEGIN RSA PRIVATE KEY") { return "PEM PKCS#1 (RSA)" }
        if text.contains("BEGIN PRIVATE KEY") { return "PEM PKCS#8" }
        if text.contains("BEGIN EC PRIVATE KEY") { return "PEM SEC1 (EC)" }
        return "Raw Key (\(raw.count)B)"
    }
}

// MARK: Fixed Bonjour Pairing Scanner (No -65569 DefunctConnection)

@MainActor
final class BonjourPairingScanner: ObservableObject {
    @Published private(set) var isScanning = false
    @Published private(set) var discoveredServices: [DiscoveredPairingService] = []
    @Published private(set) var statusText = "Sẵn sàng quét"

    private var browser: NWBrowser?
    private let queue = DispatchQueue(label: "com.aetherstage.bonjour")
    private let logStore: StageLogStore
    private var bgObserver: NSObjectProtocol?

    init(logStore: StageLogStore) {
        self.logStore = logStore
        bgObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.isScanning else { return }
                self.stop(reason: "Đã tạm dừng quét khi xuống nền")
            }
        }
    }

    func toggleScan() {
        if isScanning { stop() } else { start() }
    }

    func start() {
        stop()
        discoveredServices.removeAll()
        isScanning = true
        statusText = "Đang quét _remotepairing._tcp..."

        let params = NWParameters()
        params.includePeerToPeer = true
        let newBrowser = NWBrowser(for: .bonjour(type: "_remotepairing._tcp", domain: "local."), using: params)

        newBrowser.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                Task { @MainActor [weak self] in
                    self?.statusText = "Đang lắng nghe _remotepairing._tcp..."
                }
            case .waiting:
                Task { @MainActor [weak self] in
                    self?.statusText = "Chờ quyền Mạng cục bộ (Cài đặt → AetherStage → Mạng cục bộ)"
                }
            case .failed(let err):
                let desc = err.localizedDescription
                let isDefunct = desc.contains("-65569") || desc.contains("DefunctConnection")
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.cleanupBrowser()
                    self.isScanning = false
                    if isDefunct {
                        self.statusText = self.discoveredServices.isEmpty
                            ? "Phiên mDNS tạm ngắt — bấm Quét lại khi bật Wi-Fi / LocalDevVPN."
                            : "Tìm thấy \(self.discoveredServices.count) dịch vụ (mDNS đã đóng phiên)."
                    } else {
                        self.statusText = "Tạm dừng quét: \(desc)"
                    }
                    self.logStore.log(.pairing, .warn, "Bonjour dừng: \(desc)")
                }
            case .cancelled:
                break
            default:
                break
            }
        }

        newBrowser.browseResultsChangedHandler = { [weak self] results, _ in
            let mapped: [DiscoveredPairingService] = results.compactMap { res in
                if case .service(let name, let type, let domain, _) = res.endpoint {
                    return DiscoveredPairingService(name: name, type: type, domain: domain)
                }
                return nil
            }.sorted { $0.name < $1.name }

            Task { @MainActor [weak self] in
                guard let self else { return }
                self.discoveredServices = mapped
                if !mapped.isEmpty {
                    self.statusText = "Tìm thấy \(mapped.count) dịch vụ Remote Pairing"
                    self.logStore.log(.pairing, .info, "Tìm thấy \(mapped.count) dịch vụ _remotepairing._tcp")
                }
            }
        }

        browser = newBrowser
        newBrowser.start(queue: queue)
    }

    func stop(reason: String? = nil) {
        cleanupBrowser()
        isScanning = false
        if let reason {
            statusText = reason
        } else {
            statusText = discoveredServices.isEmpty ? "Đã dừng quét" : "Tìm thấy \(discoveredServices.count) dịch vụ"
        }
    }

    private func cleanupBrowser() {
        browser?.stateUpdateHandler = nil
        browser?.browseResultsChangedHandler = nil
        browser?.cancel()
        browser = nil
    }
}

// MARK: Darwin Telemetry & Ring-Buffer Log Store

enum DarwinTelemetryProbe {
    static func readMemoryMetrics() -> MemoryMetrics {
        let avail = UInt64(max(0, os_proc_available_memory()))
        var vmInfo = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr: kern_return_t = withUnsafeMutablePointer(to: &vmInfo) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        if kr == KERN_SUCCESS {
            return MemoryMetrics(
                availableBytes: avail,
                physFootprintBytes: vmInfo.phys_footprint,
                internalBytes: vmInfo.internal,
                compressedBytes: vmInfo.compressed,
                virtualBytes: vmInfo.virtual_size
            )
        }
        return MemoryMetrics(availableBytes: avail, physFootprintBytes: 0, internalBytes: 0, compressedBytes: 0, virtualBytes: 0)
    }

    static func classifyPressure(availableBytes: UInt64, thermal: ThermalLevel) -> MemoryPressureTier {
        let mb = Double(availableBytes) / 1_048_576.0
        if mb < 250.0 || thermal == .critical { return .red }
        if mb < 600.0 || thermal == .serious { return .yellow }
        return .green
    }
}

@MainActor
final class StageLogStore: ObservableObject {
    @Published private(set) var entries: [StageLogEntry] = []
    private let maxEntries = 400
    private let osLogger = Logger(subsystem: "com.aetherstage.app", category: "Stage")

    func log(_ subsystem: StageLogSubsystem, _ severity: StageLogSeverity = .info, _ message: String) {
        let entry = StageLogEntry(timestamp: Date(), subsystem: subsystem, severity: severity, message: message)
        entries.append(entry)
        if entries.count > maxEntries {
            entries.removeFirst(entries.count - maxEntries)
        }
        switch severity {
        case .info: osLogger.info("[\(subsystem.rawValue, privacy: .public)] \(message, privacy: .public)")
        case .warn: osLogger.warning("[\(subsystem.rawValue, privacy: .public)] \(message, privacy: .public)")
        case .error: osLogger.error("[\(subsystem.rawValue, privacy: .public)] \(message, privacy: .public)")
        }
    }

    func clear() { entries.removeAll() }

    func exportPlainText() -> String {
        let fmt = DateFormatter()
        fmt.dateFormat = "HH:mm:ss.SSS"
        return entries.map { "[\(fmt.string(from: $0.timestamp))][\($0.subsystem.rawValue)][\($0.severity.rawValue)] \($0.message)" }.joined(separator: "\n")
    }
}

@MainActor
final class SystemTelemetryManager: ObservableObject {
    @Published private(set) var snapshot: SystemTelemetrySnapshot
    @Published var pairingProfiles: [PairingProfile] = []
    @Published var activeProfileID: UUID?
    @Published var tunnelConfig: TunnelEndpointConfig = TunnelEndpointConfig.presets[0]
    @Published var heartbeatEnabled: Bool = false

    private let logStore: StageLogStore
    private var telemetryTask: Task<Void, Never>?
    private var heartbeatTask: Task<Void, Never>?
    private let profilesKey = "aether_pairing_profiles_v1"
    private let tunnelKey = "aether_tunnel_config_v1"

    init(logStore: StageLogStore) {
        self.logStore = logStore
        UIDevice.current.isBatteryMonitoringEnabled = true
        let mem = DarwinTelemetryProbe.readMemoryMetrics()
        let therm = ThermalLevel(state: ProcessInfo.processInfo.thermalState)
        self.snapshot = SystemTelemetrySnapshot(
            memory: mem,
            pressureTier: DarwinTelemetryProbe.classifyPressure(availableBytes: mem.availableBytes, thermal: therm),
            thermal: therm,
            batteryLevel: UIDevice.current.batteryLevel,
            isCharging: UIDevice.current.batteryState == .charging || UIDevice.current.batteryState == .full,
            tunnelState: .idle,
            timestamp: Date()
        )
        loadPersistedSettings()
        startPolling(intervalSeconds: 1.0)
    }

    var activeProfile: PairingProfile? {
        pairingProfiles.first(where: { $0.id == activeProfileID }) ?? pairingProfiles.first
    }

    func startPolling(intervalSeconds: Double) {
        telemetryTask?.cancel()
        telemetryTask = Task { [weak self] in
            while !Task.isCancelled {
                self?.refreshSnapshot()
                try? await Task.sleep(nanoseconds: UInt64(max(0.5, intervalSeconds) * 1_000_000_000))
            }
        }
    }

    func refreshSnapshot() {
        let mem = DarwinTelemetryProbe.readMemoryMetrics()
        let therm = ThermalLevel(state: ProcessInfo.processInfo.thermalState)
        let tier = DarwinTelemetryProbe.classifyPressure(availableBytes: mem.availableBytes, thermal: therm)
        snapshot = SystemTelemetrySnapshot(
            memory: mem,
            pressureTier: tier,
            thermal: therm,
            batteryLevel: UIDevice.current.batteryLevel,
            isCharging: UIDevice.current.batteryState == .charging || UIDevice.current.batteryState == .full,
            tunnelState: snapshot.tunnelState,
            timestamp: Date()
        )
    }

    func importPairingFile(url: URL, deleteSourceAfter: Bool = false) throws {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
            if deleteSourceAfter { try? FileManager.default.removeItem(at: url) }
        }
        let data = try Data(contentsOf: url)
        let label = url.deletingPathExtension().lastPathComponent
        let profile = try PairingFileParser.parse(data: data, defaultLabel: label)
        try KeychainVault.save(data: data, account: "pairing_raw_\(profile.id.uuidString)")
        pairingProfiles.insert(profile, at: 0)
        activeProfileID = profile.id
        persistProfiles()
        logStore.log(.pairing, .info, "Đã nhập Pairing \(profile.label) | UDID \(profile.udid.prefix(10))...")
    }

    func deletePairingProfile(_ profile: PairingProfile) {
        KeychainVault.delete(account: "pairing_raw_\(profile.id.uuidString)")
        pairingProfiles.removeAll { $0.id == profile.id }
        if activeProfileID == profile.id { activeProfileID = pairingProfiles.first?.id }
        persistProfiles()
        logStore.log(.pairing, .warn, "Đã xóa Pairing \(profile.label).")
    }

    func saveTunnelConfig(_ config: TunnelEndpointConfig) {
        tunnelConfig = config
        if let data = try? JSONEncoder().encode(config) {
            UserDefaults.standard.set(data, forKey: tunnelKey)
        }
    }

    func setHeartbeat(enabled: Bool) {
        heartbeatEnabled = enabled
        heartbeatTask?.cancel()
        guard enabled else { return }
        heartbeatTask = Task { [weak self] in
            var backoff: Double = 3.0
            while !Task.isCancelled {
                guard let self else { break }
                let result = await self.probeTunnelOnce()
                if case .connected = result {
                    backoff = 4.0
                } else {
                    backoff = min(30.0, backoff * 1.8)
                }
                try? await Task.sleep(nanoseconds: UInt64(backoff * 1_000_000_000))
            }
        }
    }

    @discardableResult
    func probeTunnelOnce() async -> TunnelProbeState {
        let cfg = tunnelConfig
        snapshot = SystemTelemetrySnapshot(
            memory: snapshot.memory,
            pressureTier: snapshot.pressureTier,
            thermal: snapshot.thermal,
            batteryLevel: snapshot.batteryLevel,
            isCharging: snapshot.isCharging,
            tunnelState: .probing,
            timestamp: Date()
        )
        let state = await Self.executeTCPProbe(config: cfg, timeoutSeconds: 2.5)
        snapshot = SystemTelemetrySnapshot(
            memory: snapshot.memory,
            pressureTier: snapshot.pressureTier,
            thermal: snapshot.thermal,
            batteryLevel: snapshot.batteryLevel,
            isCharging: snapshot.isCharging,
            tunnelState: state,
            timestamp: Date()
        )
        switch state {
        case .connected(let rtt, _):
            logStore.log(.tunnel, .info, "Tunnel \(cfg.host):\(cfg.port) OK (\(String(format: "%.1f", rtt)) ms)")
        case .failed(let reason, _):
            logStore.log(.tunnel, .warn, "Tunnel \(cfg.host):\(cfg.port) lỗi: \(reason)")
        default: break
        }
        return state
    }

    private nonisolated static func executeTCPProbe(config: TunnelEndpointConfig, timeoutSeconds: Double) async -> TunnelProbeState {
        guard let port = NWEndpoint.Port(rawValue: config.port) else {
            return .failed(reason: "Port không hợp lệ", checkedAt: Date())
        }
        let host = NWEndpoint.Host(config.host)
        let params: NWParameters = config.useTLS ? .tls : .tcp
        let connection = NWConnection(host: host, port: port, using: params)
        let queue = DispatchQueue(label: "com.aetherstage.tunnel.probe")
        let clock = ContinuousClock()
        let start = clock.now

        return await withCheckedContinuation { continuation in
            let lock = OSAllocatedUnfairLock(initialState: false)
            @Sendable func finish(_ result: TunnelProbeState) {
                let shouldResume = lock.withLock { already -> Bool in
                    if already { return false }
                    already = true
                    return true
                }
                guard shouldResume else { return }
                connection.stateUpdateHandler = nil
                connection.cancel()
                continuation.resume(returning: result)
            }

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let elapsed = start.duration(to: clock.now)
                    let ms = Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15
                    finish(.connected(rttMs: ms, checkedAt: Date()))
                case .failed(let err):
                    finish(.failed(reason: err.localizedDescription, checkedAt: Date()))
                case .waiting(let err):
                    finish(.failed(reason: "Waiting: \(err.localizedDescription)", checkedAt: Date()))
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeoutSeconds) {
                finish(.failed(reason: "Timeout sau \(String(format: "%.1f", timeoutSeconds))s", checkedAt: Date()))
            }
        }
    }

    private func loadPersistedSettings() {
        if let raw = try? KeychainVault.read(account: profilesKey),
           let decoded = try? JSONDecoder().decode([PairingProfile].self, from: raw) {
            pairingProfiles = decoded
            activeProfileID = decoded.first?.id
        }
        if let rawTunnel = UserDefaults.standard.data(forKey: tunnelKey),
           let decodedTunnel = try? JSONDecoder().decode(TunnelEndpointConfig.self, from: rawTunnel) {
            tunnelConfig = decodedTunnel
        }
    }

    private func persistProfiles() {
        if let encoded = try? JSONEncoder().encode(pairingProfiles) {
            try? KeychainVault.save(data: encoded, account: profilesKey)
        }
    }
}

// =============================================================================
// MARK: - MODULE 2: BINARY METADATA PARSER & ASYNC IPA WORKSPACE MANAGER
// =============================================================================

enum MachO64Inspector {
    private static let kFAT_MAGIC: UInt32 = 0xCAFEBABE
    private static let kFAT_CIGAM: UInt32 = 0xBEBAFECA
    private static let kFAT_MAGIC_64: UInt32 = 0xCAFEBABF
    private static let kFAT_CIGAM_64: UInt32 = 0xBFBAFECA
    private static let kMH_MAGIC_64: UInt32 = 0xFEEDFACF
    private static let kCPU_TYPE_ARM64: Int32 = 0x0100000C

    private static let kLC_SEGMENT_64: UInt32 = 0x19
    private static let kLC_UUID: UInt32 = 0x1B
    private static let kLC_LOAD_DYLIB: UInt32 = 0x0C
    private static let kLC_LOAD_WEAK_DYLIB: UInt32 = 0x80000018
    private static let kLC_REEXPORT_DYLIB: UInt32 = 0x8000001F
    private static let kLC_RPATH: UInt32 = 0x8000001C
    private static let kLC_CODE_SIGNATURE: UInt32 = 0x1D
    private static let kLC_ENCRYPTION_INFO_64: UInt32 = 0x2C
    private static let kLC_MAIN: UInt32 = 0x80000028
    private static let kLC_BUILD_VERSION: UInt32 = 0x32

    static func inspect(binaryURL: URL) throws -> MachOInspectionReport {
        let fullData = try Data(contentsOf: binaryURL, options: [.mappedIfSafe])
        guard fullData.count >= 32 else { throw AetherError.invalidMachO("File quá nhỏ (\(fullData.count) bytes).") }
        let (sliceData, isFat, archName) = try extractARM64Slice(from: fullData)
        return try parseThinMachO64(data: sliceData, path: binaryURL.lastPathComponent, isFat: isFat, archName: archName)
    }

    private static func extractARM64Slice(from data: Data) throws -> (Data, Bool, String) {
        let magic: UInt32 = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 0, as: UInt32.self) }
        if magic == kMH_MAGIC_64 { return (data, false, "arm64") }

        if magic == kFAT_MAGIC || magic == kFAT_CIGAM {
            let nfat = data.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: 4, as: UInt32.self)) }
            let archSize = MemoryLayout<fat_arch>.size
            guard 8 + Int(nfat) * archSize <= data.count else { throw AetherError.invalidMachO("Fat header bị cắt.") }
            for i in 0..<Int(nfat) {
                let base = 8 + i * archSize
                let cputype = data.withUnsafeBytes { Int32(bigEndian: $0.loadUnaligned(fromByteOffset: base, as: Int32.self)) }
                let subtype = data.withUnsafeBytes { Int32(bigEndian: $0.loadUnaligned(fromByteOffset: base + 4, as: Int32.self)) }
                let offset = data.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: base + 8, as: UInt32.self)) }
                let size = data.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: base + 12, as: UInt32.self)) }
                if cputype == kCPU_TYPE_ARM64 {
                    let start = Int(offset), end = start + Int(size)
                    guard start >= 0, end <= data.count, size >= 32 else { throw AetherError.invalidMachO("Slice ARM64 vượt biên.") }
                    let subName = (subtype & 0xFF) == 2 ? "arm64e" : "arm64"
                    return (data.subdata(in: start..<end), true, subName)
                }
            }
            throw AetherError.invalidMachO("Không có slice ARM64.")
        }

        if magic == kFAT_MAGIC_64 || magic == kFAT_CIGAM_64 {
            let nfat = data.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: 4, as: UInt32.self)) }
            let archSize = MemoryLayout<fat_arch_64>.size
            guard 8 + Int(nfat) * archSize <= data.count else { throw AetherError.invalidMachO("Fat64 header bị cắt.") }
            for i in 0..<Int(nfat) {
                let base = 8 + i * archSize
                let cputype = data.withUnsafeBytes { Int32(bigEndian: $0.loadUnaligned(fromByteOffset: base, as: Int32.self)) }
                let offset = data.withUnsafeBytes { UInt64(bigEndian: $0.loadUnaligned(fromByteOffset: base + 8, as: UInt64.self)) }
                let size = data.withUnsafeBytes { UInt64(bigEndian: $0.loadUnaligned(fromByteOffset: base + 16, as: UInt64.self)) }
                if cputype == kCPU_TYPE_ARM64 {
                    let start = Int(offset), end = start + Int(size)
                    guard start >= 0, end <= data.count, size >= 32 else { throw AetherError.invalidMachO("Slice ARM64 vượt biên.") }
                    return (data.subdata(in: start..<end), true, "arm64")
                }
            }
            throw AetherError.invalidMachO("Không có slice ARM64 trong Fat64.")
        }
        throw AetherError.invalidMachO(String(format: "Magic không phải Mach-O 64-bit (0x%08X).", magic))
    }

    private static func parseThinMachO64(data: Data, path: String, isFat: Bool, archName: String) throws -> MachOInspectionReport {
        let headerSize = MemoryLayout<mach_header_64>.size
        guard data.count >= headerSize else { throw AetherError.invalidMachO("Header 64-bit thiếu.") }
        let header = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 0, as: mach_header_64.self) }
        guard header.magic == kMH_MAGIC_64 else { throw AetherError.invalidMachO("Slice không phải MH_MAGIC_64.") }

        let cmdsEnd = headerSize + Int(header.sizeofcmds)
        guard cmdsEnd <= data.count else { throw AetherError.invalidMachO("sizeofcmds vượt biên.") }

        var segments: [MachOSegmentSummary] = []
        var dylibs: [String] = []
        var rpaths: [String] = []
        var uuidString = "N/A"
        var minOS = "N/A"
        var sdkVersion = "N/A"
        var isEncrypted = false
        var hasCodeSignature = false
        var hasEntryPoint = false
        var objcClasses: [String] = []
        var totalObjcClasses = 0

        var cursor = headerSize
        for _ in 0..<Int(header.ncmds) {
            guard cursor + 8 <= cmdsEnd else { break }
            let cmd = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: cursor, as: UInt32.self) }
            let cmdsize = Int(data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: cursor + 4, as: UInt32.self) })
            guard cmdsize >= 8, cursor + cmdsize <= cmdsEnd else { break }

            switch cmd {
            case kLC_SEGMENT_64:
                let segSize = MemoryLayout<segment_command_64>.size
                if cmdsize >= segSize {
                    let seg = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: cursor, as: segment_command_64.self) }
                    let segName = extractFixed16(seg.segname)
                    segments.append(MachOSegmentSummary(name: segName, vmSize: seg.vmsize, fileSize: seg.filesize, sectionCount: seg.nsects))
                    let sectSize = MemoryLayout<section_64>.size
                    var sCursor = cursor + segSize
                    for _ in 0..<Int(seg.nsects) {
                        guard sCursor + sectSize <= cursor + cmdsize else { break }
                        let sect = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: sCursor, as: section_64.self) }
                        if extractFixed16(sect.sectname) == "__objc_classname" {
                            let start = Int(sect.offset), end = start + Int(sect.size)
                            if start >= 0, end <= data.count, start < end {
                                let extracted = splitNullTerminatedStrings(data: data, range: start..<end, limit: 250)
                                totalObjcClasses += extracted.total
                                if objcClasses.count < 250 {
                                    objcClasses.append(contentsOf: extracted.sample.prefix(250 - objcClasses.count))
                                }
                            }
                        }
                        sCursor += sectSize
                    }
                }
            case kLC_UUID:
                if cmdsize >= 24 {
                    let b = (0..<16).map { data[cursor + 8 + $0] }
                    uuidString = UUID(uuid: (b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15])).uuidString
                }
            case kLC_BUILD_VERSION:
                if cmdsize >= MemoryLayout<build_version_command>.size {
                    let bv = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: cursor, as: build_version_command.self) }
                    minOS = formatPackedVersion(bv.minos)
                    sdkVersion = formatPackedVersion(bv.sdk)
                }
            case kLC_ENCRYPTION_INFO_64:
                if cmdsize >= MemoryLayout<encryption_info_command_64>.size {
                    let enc = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: cursor, as: encryption_info_command_64.self) }
                    if enc.cryptid != 0 { isEncrypted = true }
                }
            case kLC_CODE_SIGNATURE: hasCodeSignature = true
            case kLC_MAIN: hasEntryPoint = true
            case kLC_LOAD_DYLIB, kLC_LOAD_WEAK_DYLIB, kLC_REEXPORT_DYLIB:
                if cmdsize >= 24 {
                    let strOff = Int(data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: cursor + 8, as: UInt32.self) })
                    if strOff < cmdsize {
                        let s = extractCString(data: data, offset: cursor + strOff, maxLen: cmdsize - strOff)
                        if !s.isEmpty { dylibs.append(s) }
                    }
                }
            case kLC_RPATH:
                if cmdsize >= 12 {
                    let strOff = Int(data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: cursor + 8, as: UInt32.self) })
                    if strOff < cmdsize {
                        let s = extractCString(data: data, offset: cursor + strOff, maxLen: cmdsize - strOff)
                        if !s.isEmpty { rpaths.append(s) }
                    }
                }
            default: break
            }
            cursor += cmdsize
        }

        let fileTypeName: String = switch header.filetype {
        case 2: "MH_EXECUTE"
        case 6: "MH_DYLIB"
        case 8: "MH_BUNDLE"
        default: "TYPE_\(header.filetype)"
        }

        return MachOInspectionReport(
            binaryPath: path, isFatUniversal: isFat, extractedArch: archName,
            fileTypeName: fileTypeName, uuidString: uuidString, minOS: minOS,
            sdkVersion: sdkVersion, isEncrypted: isEncrypted, hasCodeSignature: hasCodeSignature,
            hasEntryPoint: hasEntryPoint, binarySizeBytes: data.count, segments: segments,
            linkedDylibs: dylibs, rpaths: rpaths, objcClassSample: objcClasses, totalObjcClassCount: totalObjcClasses
        )
    }

    private static func extractFixed16<T>(_ tuple: T) -> String {
        withUnsafeBytes(of: tuple) { raw in String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self) }
    }

    private static func extractCString(data: Data, offset: Int, maxLen: Int) -> String {
        guard offset >= 0, offset < data.count else { return "" }
        let end = min(data.count, offset + max(0, maxLen))
        var bytes: [UInt8] = []
        for idx in offset..<end {
            let b = data[idx]
            if b == 0 { break }
            bytes.append(b)
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func splitNullTerminatedStrings(data: Data, range: Range<Int>, limit: Int) -> (sample: [String], total: Int) {
        var sample: [String] = []
        var total = 0
        var current: [UInt8] = []
        current.reserveCapacity(64)
        for i in range {
            let b = data[i]
            if b == 0 {
                if !current.isEmpty {
                    total += 1
                    if sample.count < limit { sample.append(String(decoding: current, as: UTF8.self)) }
                    current.removeAll(keepingCapacity: true)
                }
            } else { current.append(b) }
        }
        return (sample, total)
    }

    private static func formatPackedVersion(_ v: UInt32) -> String {
        "\((v >> 16) & 0xFFFF).\((v >> 8) & 0xFF).\(v & 0xFF)"
    }
}

// MARK: IPA Workspace Manager (100% Background Extraction — Zero Main-Thread Freeze)

@MainActor
final class IPAWorkspaceManager: ObservableObject {
    @Published private(set) var apps: [InstalledIPAApp] = []
    @Published private(set) var isImporting = false
    @Published private(set) var importStatusText = ""

    private let logStore: StageLogStore
    private let fm = FileManager.default
    private let rootURL: URL
    private let indexURL: URL
    private var iconCache: [UUID: UIImage] = [:]

    init(logStore: StageLogStore) {
        self.logStore = logStore
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
        self.rootURL = docs.appendingPathComponent("Workspaces", isDirectory: true)
        self.indexURL = rootURL.appendingPathComponent("workspaces_index.json")
        try? fm.createDirectory(at: rootURL, withIntermediateDirectories: true)
        loadIndex()
    }

    func workspaceURL(for app: InstalledIPAApp) -> URL {
        rootURL.appendingPathComponent(app.workspaceDirName, isDirectory: true)
    }

    func appBundleURL(for app: InstalledIPAApp) -> URL {
        workspaceURL(for: app).appendingPathComponent(app.appBundleRelPath, isDirectory: true)
    }

    func dataDirectoryURL(for app: InstalledIPAApp) -> URL {
        workspaceURL(for: app).appendingPathComponent("Data", isDirectory: true)
    }

    func iconImage(for app: InstalledIPAApp) -> UIImage? {
        if let cached = iconCache[app.id] { return cached }
        guard let rel = app.iconRelPath else { return nil }
        let url = workspaceURL(for: app).appendingPathComponent(rel)
        if let img = UIImage(contentsOfFile: url.path) {
            iconCache[app.id] = img
            return img
        }
        return nil
    }

    func findEmbeddedHTMLURL(for app: InstalledIPAApp) -> URL? {
        let bundle = appBundleURL(for: app)
        let direct = bundle.appendingPathComponent("index.html")
        if fm.fileExists(atPath: direct.path) { return direct }
        guard let enumerator = fm.enumerator(at: bundle, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) else { return nil }
        var checked = 0
        for case let fileURL as URL in enumerator {
            checked += 1
            if fileURL.pathExtension.lowercased() == "html" { return fileURL }
            if checked >= 150 { break }
        }
        return nil
    }

    func listDataFiles(for app: InstalledIPAApp) -> [String] {
        let base = dataDirectoryURL(for: app)
        guard let enumerator = fm.enumerator(at: base, includingPropertiesForKeys: [.isRegularFileKey], options: [.skipsHiddenFiles]) else { return [] }
        var items: [String] = []
        for case let fileURL as URL in enumerator {
            let isFile = (try? fileURL.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) ?? false
            if isFile {
                items.append(fileURL.path.replacingOccurrences(of: base.path + "/", with: ""))
            }
            if items.count >= 150 { break }
        }
        return items.sorted()
    }

    func importIPA(from url: URL, deleteSourceAfter: Bool) async throws -> InstalledIPAApp {
        isImporting = true
        importStatusText = "Đang giải nén \(url.lastPathComponent)..."
        defer {
            isImporting = false
            importStatusText = ""
        }

        let targetRoot = self.rootURL
        let installed: InstalledIPAApp = try await Task.detached(priority: .userInitiated) {
            let localFM = FileManager.default
            let accessed = url.startAccessingSecurityScopedResource()
            defer {
                if accessed { url.stopAccessingSecurityScopedResource() }
                if deleteSourceAfter { try? localFM.removeItem(at: url) }
            }

            let id = UUID()
            let wsDirName = id.uuidString
            let wsDir = targetRoot.appendingPathComponent(wsDirName, isDirectory: true)
            let bundleDir = wsDir.appendingPathComponent("Bundle", isDirectory: true)
            let dataDir = wsDir.appendingPathComponent("Data", isDirectory: true)

            try localFM.createDirectory(at: bundleDir, withIntermediateDirectories: true)
            for sub in ["Documents", "Library/Caches", "Library/Preferences", "tmp"] {
                try localFM.createDirectory(at: dataDir.appendingPathComponent(sub, isDirectory: true), withIntermediateDirectories: true)
            }

            do {
                try localFM.unzipItem(at: url, to: bundleDir)
            } catch {
                try? localFM.removeItem(at: wsDir)
                throw AetherError.ipaExtractionFailed(error.localizedDescription)
            }

            let payloadDir = bundleDir.appendingPathComponent("Payload", isDirectory: true)
            let payloadContents = (try? localFM.contentsOfDirectory(at: payloadDir, includingPropertiesForKeys: nil)) ?? []
            guard let appBundle = payloadContents.first(where: { $0.pathExtension.lowercased() == "app" }) else {
                try? localFM.removeItem(at: wsDir)
                throw AetherError.ipaExtractionFailed("Tệp chọn không phải gói .ipa hợp lệ (thiếu Payload/*.app).")
            }

            let infoURL = appBundle.appendingPathComponent("Info.plist")
            guard let plistData = try? Data(contentsOf: infoURL),
                  let plist = try? PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any] else {
                try? localFM.removeItem(at: wsDir)
                throw AetherError.ipaExtractionFailed("Không thể đọc Info.plist.")
            }

            let bundleID = (plist["CFBundleIdentifier"] as? String) ?? "unknown.bundle"
            let displayName = (plist["CFBundleDisplayName"] as? String) ?? (plist["CFBundleName"] as? String) ?? appBundle.deletingPathExtension().lastPathComponent
            let version = (plist["CFBundleShortVersionString"] as? String) ?? "1.0"
            let executable = (plist["CFBundleExecutable"] as? String) ?? appBundle.deletingPathExtension().lastPathComponent
            let binaryURL = appBundle.appendingPathComponent(executable)

            await MainActor.run {
                self.importStatusText = "Đang hoàn tất gói \(displayName)..."
            }

            let report: MachOInspectionReport
            do {
                report = try MachO64Inspector.inspect(binaryURL: binaryURL)
            } catch {
                try? localFM.removeItem(at: wsDir)
                throw error
            }

            let iconRel = Self.extractBestIconOffMain(in: appBundle, plist: plist, workspaceDir: wsDir)
            let sizeBytes = Self.computeDirectorySizeOffMain(wsDir)
            let relAppPath = appBundle.path.replacingOccurrences(of: wsDir.path + "/", with: "")

            return InstalledIPAApp(
                id: id, bundleID: bundleID, displayName: displayName, version: version,
                executableName: executable, workspaceDirName: wsDirName, appBundleRelPath: relAppPath,
                iconRelPath: iconRel, totalSizeBytes: sizeBytes, installedAt: Date(), machOReport: report
            )
        }.value

        apps.insert(installed, at: 0)
        persistIndex()
        logStore.log(.workspace, .info, "Đã nhập \(installed.displayName) (\(installed.bundleID))")
        return installed
    }

    func resetAppData(for app: InstalledIPAApp) {
        let dataDir = dataDirectoryURL(for: app)
        try? fm.removeItem(at: dataDir)
        for sub in ["Documents", "Library/Caches", "Library/Preferences", "tmp"] {
            try? fm.createDirectory(at: dataDir.appendingPathComponent(sub, isDirectory: true), withIntermediateDirectories: true)
        }
        logStore.log(.workspace, .info, "Đã xóa /Data của \(app.displayName).")
    }

    func deleteApp(_ app: InstalledIPAApp) {
        try? fm.removeItem(at: workspaceURL(for: app))
        iconCache.removeValue(forKey: app.id)
        apps.removeAll { $0.id == app.id }
        persistIndex()
        logStore.log(.workspace, .warn, "Đã gỡ \(app.displayName).")
    }

    private nonisolated static func extractBestIconOffMain(in appBundle: URL, plist: [String: Any], workspaceDir: URL) -> String? {
        var candidates: [String] = []
        if let icons = plist["CFBundleIcons"] as? [String: Any],
           let primary = icons["CFBundlePrimaryIcon"] as? [String: Any],
           let files = primary["CFBundleIconFiles"] as? [String] {
            candidates.append(contentsOf: files.reversed())
        }
        let allFiles = (try? FileManager.default.contentsOfDirectory(at: appBundle, includingPropertiesForKeys: nil)) ?? []
        for prefix in candidates {
            if let match = allFiles.first(where: { $0.lastPathComponent.hasPrefix(prefix) && $0.pathExtension.lowercased() == "png" }),
               let img = UIImage(contentsOfFile: match.path),
               let pngData = img.pngData() {
                let dst = workspaceDir.appendingPathComponent("icon_cached.png")
                try? pngData.write(to: dst, options: .atomic)
                return "icon_cached.png"
            }
        }
        return nil
    }

    private nonisolated static func computeDirectorySizeOffMain(_ url: URL) -> Int64 {
        guard let enumerator = FileManager.default.enumerator(at: url, includingPropertiesForKeys: [.fileSizeKey]) else { return 0 }
        var total: Int64 = 0
        for case let fileURL as URL in enumerator {
            if let sz = try? fileURL.resourceValues(forKeys: [.fileSizeKey]).fileSize { total += Int64(sz) }
        }
        return total
    }

    private func loadIndex() {
        guard let data = try? Data(contentsOf: indexURL),
              let decoded = try? JSONDecoder().decode([InstalledIPAApp].self, from: data) else { return }
        apps = decoded
    }

    private func persistIndex() {
        if let data = try? JSONEncoder().encode(apps) { try? data.write(to: indexURL, options: .atomic) }
    }
}

// =============================================================================
// MARK: - MODULE 3: MULTI-WINDOW STAGE & METAL MULTI-CAM PIP ENGINE
// =============================================================================

@MainActor
final class WindowStageManager: ObservableObject {
    static let maxConcurrentWindows = 4

    @Published var sessions: [WindowSessionState] = []
    @Published var activeSessionID: UUID?
    @Published var canvasSize: CGSize = CGSize(width: 390, height: 680)
    @Published private(set) var revision: Int = 0

    private let logStore: StageLogStore
    private let geometryURL: URL
    private var savedGeometries: [String: SavedWindowGeometry] = [:]

    init(logStore: StageLogStore) {
        self.logStore = logStore
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        self.geometryURL = docs.appendingPathComponent("workspace_frames.json")
        loadGeometries()
    }

    var visibleSessions: [WindowSessionState] {
        sessions.filter { !$0.isMinimized }.sorted { $0.zIndex < $1.zIndex }
    }

    var minimizedSessions: [WindowSessionState] {
        sessions.filter { $0.isMinimized }
    }

    private func bumpRevision() { revision &+= 1 }

    @discardableResult
    func openAppWorkspace(app: InstalledIPAApp) throws -> WindowSessionState {
        if let existing = sessions.first(where: {
            if case .appWorkspace(let id) = $0.content { return id == app.id }
            return false
        }) {
            restoreAndFocus(id: existing.id)
            return existing
        }
        guard sessions.count < Self.maxConcurrentWindows else { throw AetherError.maxWindowsReached }
        return appendSession(title: app.displayName, content: .appWorkspace(appID: app.id), geomKey: "ipa:\(app.bundleID)")
    }

    @discardableResult
    func openWebStage(urlString: String, title: String) throws -> WindowSessionState {
        guard sessions.count < Self.maxConcurrentWindows else { throw AetherError.maxWindowsReached }
        let cleanTitle = title.isEmpty ? "Web Stage #\(sessions.count + 1)" : title
        return appendSession(title: cleanTitle, content: .webStage(urlString: urlString, title: cleanTitle), geomKey: "web:\(sessions.count)")
    }

    private func appendSession(title: String, content: WindowContentKind, geomKey: String) -> WindowSessionState {
        let nextZ = (sessions.map(\.zIndex).max() ?? 0) + 1
        let defaultW = min(max(240, canvasSize.width * 0.86), max(240, canvasSize.width - 16))
        let defaultH = min(max(280, canvasSize.height * 0.62), max(280, canvasSize.height - 24))
        let offset = CGFloat(sessions.count) * 20.0
        var frame = CGRect(x: 8 + offset, y: 12 + offset, width: defaultW, height: defaultH)
        var pinned = false

        if let saved = savedGeometries[geomKey] {
            frame = clampFrame(CGRect(x: saved.x, y: saved.y, width: saved.width, height: saved.height))
            pinned = saved.isPinned
        }

        let session = WindowSessionState(id: UUID(), title: title, content: content, frame: clampFrame(frame), zIndex: nextZ, isPinned: pinned)
        sessions.append(session)
        activeSessionID = session.id
        bumpRevision()
        logStore.log(.stage, .info, "Mở cửa sổ '\(title)' (\(sessions.count)/\(Self.maxConcurrentWindows))")
        return session
    }

    func focus(id: UUID) {
        guard activeSessionID != id, let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        let maxZ = sessions.map(\.zIndex).max() ?? 0
        sessions[idx].zIndex = sessions[idx].isPinned ? maxZ + 100 : maxZ + 1
        sessions[idx].lastInteractionAt = Date()
        activeSessionID = id
        bumpRevision()
    }

    func restoreAndFocus(id: UUID) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions[idx].isMinimized = false
        let maxZ = sessions.map(\.zIndex).max() ?? 0
        sessions[idx].zIndex = sessions[idx].isPinned ? maxZ + 100 : maxZ + 1
        sessions[idx].lastInteractionAt = Date()
        activeSessionID = id
        bumpRevision()
    }

    func updateFrame(id: UUID, frame: CGRect) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions[idx].frame = clampFrame(frame)
        sessions[idx].lastInteractionAt = Date()
        saveGeometry(for: sessions[idx])
        bumpRevision()
    }

    func togglePin(id: UUID) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions[idx].isPinned.toggle()
        if sessions[idx].isPinned {
            sessions[idx].isFrozen = false
            sessions[idx].zIndex = (sessions.map(\.zIndex).max() ?? 0) + 100
            activeSessionID = id
        }
        saveGeometry(for: sessions[idx])
        bumpRevision()
    }

    func toggleMute(id: UUID) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions[idx].isMuted.toggle()
        bumpRevision()
    }

    func toggleFreeze(id: UUID) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions[idx].isFrozen.toggle()
        bumpRevision()
    }

    func toggleMinimize(id: UUID) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions[idx].isMinimized.toggle()
        bumpRevision()
    }

    func toggleMaximize(id: UUID) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        if sessions[idx].isMaximized {
            if let old = sessions[idx].restoredFrame { sessions[idx].frame = clampFrame(old) }
            sessions[idx].isMaximized = false
        } else {
            sessions[idx].restoredFrame = sessions[idx].frame
            sessions[idx].frame = CGRect(x: 6, y: 6, width: max(180, canvasSize.width - 12), height: max(220, canvasSize.height - 12))
            sessions[idx].isMaximized = true
        }
        sessions[idx].zIndex = (sessions.map(\.zIndex).max() ?? 0) + 1
        activeSessionID = id
        bumpRevision()
    }

    func close(id: UUID) {
        sessions.removeAll { $0.id == id }
        if activeSessionID == id { activeSessionID = visibleSessions.last?.id }
        bumpRevision()
    }

    func applyLayout(_ preset: StageLayoutPreset) {
        let activeIDs = sessions.indices.filter { !sessions[$0].isMinimized }
        guard !activeIDs.isEmpty else { return }
        let w = max(200, canvasSize.width)
        let h = max(240, canvasSize.height)
        let pad: CGFloat = 8

        for (order, idx) in activeIDs.enumerated() {
            sessions[idx].isMaximized = false
            switch preset {
            case .cascade:
                let cw = min(w - 24, max(220, w * 0.84))
                let ch = min(h - 32, max(240, h * 0.60))
                let step = CGFloat(order) * 22
                sessions[idx].frame = clampFrame(CGRect(x: pad + step, y: pad + step, width: cw, height: ch))
            case .split1x2:
                let count = max(1, min(activeIDs.count, 2))
                let rowH = (h - pad * CGFloat(count + 1)) / CGFloat(count)
                let row = order % count
                sessions[idx].frame = CGRect(x: pad, y: pad + CGFloat(row) * (rowH + pad), width: w - pad * 2, height: max(200, rowH))
            case .quad2x2:
                let colW = max(168, (w - pad * 3) / 2)
                let rowH = max(200, (h - pad * 3) / 2)
                sessions[idx].frame = CGRect(
                    x: pad + CGFloat(order % 2) * (colW + pad),
                    y: pad + CGFloat((order / 2) % 2) * (rowH + pad),
                    width: colW, height: rowH
                )
            case .focusStrip:
                if order == 0 {
                    sessions[idx].frame = CGRect(x: pad, y: pad, width: w - pad * 2, height: max(220, h * 0.62 - pad))
                } else {
                    let stripCount = max(1, activeIDs.count - 1)
                    let itemW = max(168, (w - pad * CGFloat(stripCount + 1)) / CGFloat(stripCount))
                    let topY = h * 0.62 + pad
                    sessions[idx].frame = clampFrame(CGRect(x: pad + CGFloat(order - 1) * (itemW + pad), y: topY, width: itemW, height: max(180, h - topY - pad)))
                }
            }
            saveGeometry(for: sessions[idx])
        }
        bumpRevision()
    }

    func updateAllEffectiveFPS(_ fps: Int) {
        var changed = false
        for idx in sessions.indices {
            let target = sessions[idx].isFrozen ? 0 : fps
            if sessions[idx].effectiveFPS != target {
                sessions[idx].effectiveFPS = target
                changed = true
            }
        }
        if changed { bumpRevision() }
    }

    @discardableResult
    func freezeLowestPriorityWindow() -> String? {
        let candidates = sessions.filter { !$0.isPinned && !$0.isFrozen }
        guard let victim = candidates.min(by: { a, b in
            if a.isMinimized != b.isMinimized { return a.isMinimized }
            return a.lastInteractionAt < b.lastInteractionAt
        }), let idx = sessions.firstIndex(where: { $0.id == victim.id }) else { return nil }
        sessions[idx].isFrozen = true
        sessions[idx].effectiveFPS = 0
        bumpRevision()
        return sessions[idx].title
    }

    func clampFrame(_ f: CGRect) -> CGRect {
        let maxW = max(168, canvasSize.width - 8)
        let maxH = max(200, canvasSize.height - 8)
        let w = min(max(168, f.width), maxW)
        let h = min(max(200, f.height), maxH)
        let x = min(max(4, f.origin.x), max(4, canvasSize.width - w - 4))
        let y = min(max(4, f.origin.y), max(4, canvasSize.height - h - 4))
        return CGRect(x: x, y: y, width: w, height: h)
    }

    private func geometryKey(for s: WindowSessionState) -> String {
        switch s.content {
        case .appWorkspace(let id): return "ipa:\(id.uuidString)"
        case .webStage(_, let title): return "web:\(title)"
        }
    }

    private func saveGeometry(for s: WindowSessionState) {
        let key = geometryKey(for: s)
        savedGeometries[key] = SavedWindowGeometry(key: key, x: s.frame.origin.x, y: s.frame.origin.y, width: s.frame.width, height: s.frame.height, isPinned: s.isPinned)
        if let data = try? JSONEncoder().encode(Array(savedGeometries.values)) { try? data.write(to: geometryURL, options: .atomic) }
    }

    private func loadGeometries() {
        guard let data = try? Data(contentsOf: geometryURL),
              let items = try? JSONDecoder().decode([SavedWindowGeometry].self, from: data) else { return }
        for item in items { savedGeometries[item.key] = item }
    }
}

// MARK: Isolated Web Stage & Clean App Container Window (Mach-O Screen Hidden)

final class IsolatedWebStageController: UIViewController, WKNavigationDelegate, UITextFieldDelegate {
    private let initialURLString: String
    private let localFileURL: URL?
    private var webView: WKWebView!
    private let addressField = UITextField()
    private let progressView = UIProgressView(progressViewStyle: .bar)
    private var progressObservation: NSKeyValueObservation?
    private var isFrozen = false

    init(urlString: String, localFileURL: URL? = nil) {
        self.initialURLString = urlString
        self.localFileURL = localFileURL
        super.init(nibName: nil, bundle: nil)
    }
    required init?(coder: NSCoder) { fatalError() }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground

        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.allowsInlineMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = []

        webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = self
        webView.translatesAutoresizingMaskIntoConstraints = false

        let bar = UIStackView()
        bar.axis = .horizontal
        bar.spacing = 6
        bar.alignment = .center
        bar.layoutMargins = UIEdgeInsets(top: 4, left: 8, bottom: 4, right: 8)
        bar.isLayoutMarginsRelativeArrangement = true
        bar.backgroundColor = .secondarySystemBackground
        bar.translatesAutoresizingMaskIntoConstraints = false

        let backBtn = makeBarButton(symbol: "chevron.left", action: #selector(goBack))
        let reloadBtn = makeBarButton(symbol: "arrow.clockwise", action: #selector(reloadPage))

        addressField.text = localFileURL?.lastPathComponent ?? initialURLString
        addressField.font = .systemFont(ofSize: 12)
        addressField.textColor = .label
        addressField.backgroundColor = .tertiarySystemBackground
        addressField.layer.cornerRadius = 8
        addressField.leftView = UIView(frame: CGRect(x: 0, y: 0, width: 8, height: 1))
        addressField.leftViewMode = .always
        addressField.autocapitalizationType = .none
        addressField.autocorrectionType = .no
        addressField.keyboardType = .URL
        addressField.returnKeyType = .go
        addressField.delegate = self
        addressField.heightAnchor.constraint(equalToConstant: 24).isActive = true

        bar.addArrangedSubview(backBtn)
        bar.addArrangedSubview(addressField)
        bar.addArrangedSubview(reloadBtn)

        progressView.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(bar)
        view.addSubview(progressView)
        view.addSubview(webView)

        NSLayoutConstraint.activate([
            bar.topAnchor.constraint(equalTo: view.topAnchor),
            bar.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            bar.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            bar.heightAnchor.constraint(equalToConstant: 34),

            progressView.topAnchor.constraint(equalTo: bar.bottomAnchor),
            progressView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            progressView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            progressView.heightAnchor.constraint(equalToConstant: 2),

            webView.topAnchor.constraint(equalTo: progressView.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            webView.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])

        progressObservation = webView.observe(\.estimatedProgress, options: [.new]) { [weak self] _, _ in
            Task { @MainActor in
                guard let self else { return }
                let p = Float(self.webView.estimatedProgress)
                self.progressView.setProgress(p, animated: true)
                self.progressView.isHidden = p >= 1.0
            }
        }

        if let localFileURL {
            webView.loadFileURL(localFileURL, allowingReadAccessTo: localFileURL.deletingLastPathComponent())
        } else {
            loadURL(initialURLString)
        }
    }

    func setMuted(_ muted: Bool) {
        webView?.evaluateJavaScript("document.querySelectorAll('video,audio').forEach(e=>{e.muted=\(muted ? "true" : "false");});", completionHandler: nil)
    }

    func setFrozen(_ frozen: Bool) {
        guard frozen != isFrozen else { return }
        isFrozen = frozen
        if frozen {
            webView?.stopLoading()
            webView?.evaluateJavaScript("document.querySelectorAll('video,audio').forEach(e=>e.pause());", completionHandler: nil)
        }
    }

    private func makeBarButton(symbol: String, action: Selector) -> UIButton {
        let btn = UIButton(type: .system)
        btn.setImage(UIImage(systemName: symbol, withConfiguration: UIImage.SymbolConfiguration(pointSize: 12, weight: .semibold)), for: .normal)
        btn.widthAnchor.constraint(equalToConstant: 24).isActive = true
        btn.addTarget(self, action: action, for: .touchUpInside)
        return btn
    }

    private func loadURL(_ text: String) {
        var raw = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if !raw.contains("://") { raw = "https://" + raw }
        if let url = URL(string: raw) { webView.load(URLRequest(url: url)) }
    }

    @objc private func goBack() { if webView.canGoBack { webView.goBack() } }
    @objc private func reloadPage() { webView.reload() }
    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        textField.resignFirstResponder()
        loadURL(textField.text ?? "")
        return true
    }
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        addressField.text = webView.url?.absoluteString
    }
}

struct AppWorkspaceWindowView: View {
    let app: InstalledIPAApp
    let icon: UIImage?
    let dataFiles: [String]
    let embeddedHTMLURL: URL?
    let onLaunchWeb: (String) -> Void
    let onLaunchEmbeddedHTML: (URL) -> Void
    let onResetData: () -> Void

    @State private var companionURL = "https://"
    @State private var showDataFiles = false
    @State private var didReset = false

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                HStack(spacing: 12) {
                    Group {
                        if let icon {
                            Image(uiImage: icon)
                                .resizable()
                                .scaledToFill()
                        } else {
                            ZStack {
                                Color.white.opacity(0.12)
                                Image(systemName: "app.fill")
                                    .font(.title2)
                                    .foregroundStyle(.white)
                            }
                        }
                    }
                    .frame(width: 54, height: 54)
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))

                    VStack(alignment: .leading, spacing: 3) {
                        Text(app.displayName)
                            .font(.headline)
                            .lineLimit(1)
                        Text("v\(app.version) • \(ByteCountFormatter.string(fromByteCount: app.totalSizeBytes, countStyle: .file))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("Sandbox Độc Lập")
                            .font(.caption2.bold())
                            .foregroundStyle(.green)
                    }
                    Spacer()
                }
                .padding(12)
                .background(Color(white: 0.12), in: RoundedRectangle(cornerRadius: 16, style: .continuous))

                VStack(alignment: .leading, spacing: 8) {
                    Label("Giới hạn thực thi nhị phân iOS", systemImage: "info.circle.fill")
                        .font(.caption.bold())
                        .foregroundStyle(.orange)
                    Text("AetherStage chạy thuần Swift không kèm lõi ký số/ZSign nên chưa thể khởi chạy trực tiếp nhị phân ứng dụng bên thứ 3 trong cửa sổ này. Bạn có thể mở Web/Cloud tương ứng trong cửa sổ hoặc quản lý dữ liệu Sandbox bên dưới.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
                .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

                if let htmlURL = embeddedHTMLURL {
                    Button {
                        onLaunchEmbeddedHTML(htmlURL)
                    } label: {
                        Label("Mở giao diện HTML nội bộ của gói", systemImage: "safari.fill")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                }

                VStack(alignment: .leading, spacing: 8) {
                    Text("Mở Web / Cloud Stage cho cửa sổ này")
                        .font(.caption.bold())
                        .foregroundStyle(.secondary)
                    HStack(spacing: 8) {
                        TextField("https://...", text: $companionURL)
                            .textFieldStyle(.roundedBorder)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                            .font(.caption)
                        Button("Mở") {
                            onLaunchWeb(companionURL)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                }
                .padding(12)
                .background(Color(white: 0.12), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("Thư mục /Data (\(dataFiles.count) tệp)")
                            .font(.caption.bold())
                        Spacer()
                        Button(showDataFiles ? "Ẩn" : "Xem") {
                            showDataFiles.toggle()
                        }
                        .font(.caption)
                    }
                    if showDataFiles {
                        if dataFiles.isEmpty {
                            Text("Thư mục /Data đang trống.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(dataFiles.prefix(40), id: \.self) { path in
                                Text(path)
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                    }
                    Button(role: .destructive) {
                        onResetData()
                        didReset = true
                    } label: {
                        Label(didReset ? "Đã xóa dữ liệu /Data" : "Reset dữ liệu /Data", systemImage: "arrow.counterclockwise")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(12)
                .background(Color(white: 0.12), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
            .padding(12)
        }
        .background(Color.black)
    }
}

// MARK: Native Floating Window Container

final class FloatingWindowContainerView: UIView {
    let sessionID: UUID
    private let titleBar = UIVisualEffectView(effect: UIBlurEffect(style: .systemChromeMaterialDark))
    private let titleLabel = UILabel()
    private let statusBadge = UILabel()
    private let pinBtn = UIButton(type: .system)
    private let muteBtn = UIButton(type: .system)
    private let freezeBtn = UIButton(type: .system)
    private let minBtn = UIButton(type: .system)
    private let closeBtn = UIButton(type: .system)
    private let contentHost = UIView()
    private let freezeOverlay = UIVisualEffectView(effect: UIBlurEffect(style: .systemMaterialDark))
    private let resizeHandle = UIView()

    private var dragOrigin = CGPoint.zero
    private var resizeStartSize = CGSize.zero

    var onFocus: (() -> Void)?
    var onFrameChanged: ((CGRect) -> Void)?
    var onDoubleTapTitle: (() -> Void)?
    var onTogglePin: (() -> Void)?
    var onToggleMute: (() -> Void)?
    var onToggleFreeze: (() -> Void)?
    var onToggleMinimize: (() -> Void)?
    var onClose: (() -> Void)?
    var clampClosure: ((CGRect) -> CGRect)?

    init(sessionID: UUID, frame: CGRect) {
        self.sessionID = sessionID
        super.init(frame: frame)
        setupUI()
    }
    required init?(coder: NSCoder) { fatalError() }

    private func setupUI() {
        backgroundColor = .secondarySystemBackground
        layer.cornerRadius = 20
        layer.cornerCurve = .continuous
        layer.borderWidth = 1
        layer.borderColor = UIColor.separator.cgColor
        clipsToBounds = true

        titleBar.translatesAutoresizingMaskIntoConstraints = false
        addSubview(titleBar)

        titleLabel.font = .systemFont(ofSize: 13, weight: .semibold)
        titleLabel.textColor = .label
        titleLabel.lineBreakMode = .byTruncatingTail

        statusBadge.font = .monospacedSystemFont(ofSize: 9, weight: .bold)
        statusBadge.textColor = .systemBlue
        statusBadge.backgroundColor = UIColor.systemBlue.withAlphaComponent(0.16)
        statusBadge.layer.cornerRadius = 6
        statusBadge.clipsToBounds = true
        statusBadge.textAlignment = .center
        statusBadge.widthAnchor.constraint(greaterThanOrEqualToConstant: 40).isActive = true

        configureBtn(pinBtn, symbol: "pin", tint: .secondaryLabel, action: #selector(tapPin))
        configureBtn(muteBtn, symbol: "speaker.wave.2", tint: .secondaryLabel, action: #selector(tapMute))
        configureBtn(freezeBtn, symbol: "snowflake", tint: .secondaryLabel, action: #selector(tapFreeze))
        configureBtn(minBtn, symbol: "minus", tint: .systemYellow, action: #selector(tapMin))
        configureBtn(closeBtn, symbol: "xmark", tint: .systemRed, action: #selector(tapClose))

        let stack = UIStackView(arrangedSubviews: [titleLabel, statusBadge, pinBtn, muteBtn, freezeBtn, minBtn, closeBtn])
        stack.axis = .horizontal
        stack.spacing = 4
        stack.alignment = .center
        stack.translatesAutoresizingMaskIntoConstraints = false
        titleBar.contentView.addSubview(stack)

        contentHost.translatesAutoresizingMaskIntoConstraints = false
        contentHost.clipsToBounds = true
        addSubview(contentHost)

        freezeOverlay.translatesAutoresizingMaskIntoConstraints = false
        freezeOverlay.isHidden = true
        let frozenLabel = UILabel()
        frozenLabel.text = "FROZEN"
        frozenLabel.font = .systemFont(ofSize: 13, weight: .bold)
        frozenLabel.textColor = .secondaryLabel
        frozenLabel.translatesAutoresizingMaskIntoConstraints = false
        freezeOverlay.contentView.addSubview(frozenLabel)
        addSubview(freezeOverlay)

        resizeHandle.translatesAutoresizingMaskIntoConstraints = false
        resizeHandle.backgroundColor = UIColor.tertiaryLabel.withAlphaComponent(0.35)
        resizeHandle.layer.cornerRadius = 11
        addSubview(resizeHandle)

        NSLayoutConstraint.activate([
            titleBar.topAnchor.constraint(equalTo: topAnchor),
            titleBar.leadingAnchor.constraint(equalTo: leadingAnchor),
            titleBar.trailingAnchor.constraint(equalTo: trailingAnchor),
            titleBar.heightAnchor.constraint(equalToConstant: 38),

            stack.leadingAnchor.constraint(equalTo: titleBar.contentView.leadingAnchor, constant: 10),
            stack.trailingAnchor.constraint(equalTo: titleBar.contentView.trailingAnchor, constant: -8),
            stack.centerYAnchor.constraint(equalTo: titleBar.contentView.centerYAnchor),

            contentHost.topAnchor.constraint(equalTo: titleBar.bottomAnchor),
            contentHost.leadingAnchor.constraint(equalTo: leadingAnchor),
            contentHost.trailingAnchor.constraint(equalTo: trailingAnchor),
            contentHost.bottomAnchor.constraint(equalTo: bottomAnchor),

            freezeOverlay.topAnchor.constraint(equalTo: contentHost.topAnchor),
            freezeOverlay.leadingAnchor.constraint(equalTo: contentHost.leadingAnchor),
            freezeOverlay.trailingAnchor.constraint(equalTo: contentHost.trailingAnchor),
            freezeOverlay.bottomAnchor.constraint(equalTo: contentHost.bottomAnchor),
            frozenLabel.centerXAnchor.constraint(equalTo: freezeOverlay.contentView.centerXAnchor),
            frozenLabel.centerYAnchor.constraint(equalTo: freezeOverlay.contentView.centerYAnchor),

            resizeHandle.widthAnchor.constraint(equalToConstant: 22),
            resizeHandle.heightAnchor.constraint(equalToConstant: 22),
            resizeHandle.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -4),
            resizeHandle.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -4)
        ])

        titleBar.addGestureRecognizer(UIPanGestureRecognizer(target: self, action: #selector(handleTitlePan(_:))))
        let dbl = UITapGestureRecognizer(target: self, action: #selector(handleDoubleTap))
        dbl.numberOfTapsRequired = 2
        titleBar.addGestureRecognizer(dbl)
        resizeHandle.addGestureRecognizer(UIPanGestureRecognizer(target: self, action: #selector(handleResizePan(_:))))
    }

    func attachContentView(_ childView: UIView) {
        contentHost.subviews.forEach { $0.removeFromSuperview() }
        childView.translatesAutoresizingMaskIntoConstraints = false
        contentHost.addSubview(childView)
        NSLayoutConstraint.activate([
            childView.topAnchor.constraint(equalTo: contentHost.topAnchor),
            childView.leadingAnchor.constraint(equalTo: contentHost.leadingAnchor),
            childView.trailingAnchor.constraint(equalTo: contentHost.trailingAnchor),
            childView.bottomAnchor.constraint(equalTo: contentHost.bottomAnchor)
        ])
    }

    func applyState(_ state: WindowSessionState, isActive: Bool) {
        titleLabel.text = state.title
        if state.isFrozen {
            statusBadge.text = " FRZ "
            statusBadge.textColor = .systemRed
            layer.borderColor = UIColor.systemRed.withAlphaComponent(0.6).cgColor
        } else {
            statusBadge.text = " \(state.effectiveFPS)FPS "
            statusBadge.textColor = state.effectiveFPS <= 5 ? .systemOrange : .systemBlue
            layer.borderColor = isActive ? UIColor.systemBlue.withAlphaComponent(0.75).cgColor : UIColor.separator.cgColor
        }
        pinBtn.setImage(UIImage(systemName: state.isPinned ? "pin.fill" : "pin"), for: .normal)
        pinBtn.tintColor = state.isPinned ? .systemBlue : .secondaryLabel
        muteBtn.setImage(UIImage(systemName: state.isMuted ? "speaker.slash.fill" : "speaker.wave.2"), for: .normal)
        muteBtn.tintColor = state.isMuted ? .systemOrange : .secondaryLabel
        freezeBtn.tintColor = state.isFrozen ? .systemBlue : .secondaryLabel
        freezeOverlay.isHidden = !state.isFrozen
    }

    override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView? {
        let hit = super.hitTest(point, with: event)
        if hit != nil { onFocus?() }
        return hit
    }

    private func configureBtn(_ btn: UIButton, symbol: String, tint: UIColor, action: Selector) {
        btn.setImage(UIImage(systemName: symbol, withConfiguration: UIImage.SymbolConfiguration(pointSize: 11, weight: .semibold)), for: .normal)
        btn.tintColor = tint
        btn.widthAnchor.constraint(equalToConstant: 24).isActive = true
        btn.heightAnchor.constraint(equalToConstant: 24).isActive = true
        btn.addTarget(self, action: action, for: .touchUpInside)
    }

    @objc private func handleTitlePan(_ g: UIPanGestureRecognizer) {
        guard let parent = superview else { return }
        switch g.state {
        case .began: onFocus?(); dragOrigin = frame.origin
        case .changed:
            let t = g.translation(in: parent)
            let next = CGRect(x: dragOrigin.x + t.x, y: dragOrigin.y + t.y, width: frame.width, height: frame.height)
            frame = clampClosure?(next) ?? next
        case .ended, .cancelled: onFrameChanged?(frame)
        default: break
        }
    }

    @objc private func handleResizePan(_ g: UIPanGestureRecognizer) {
        guard let parent = superview else { return }
        switch g.state {
        case .began: onFocus?(); resizeStartSize = frame.size
        case .changed:
            let t = g.translation(in: parent)
            let next = CGRect(x: frame.origin.x, y: frame.origin.y, width: resizeStartSize.width + t.x, height: resizeStartSize.height + t.y)
            frame = clampClosure?(next) ?? next
        case .ended, .cancelled: onFrameChanged?(frame)
        default: break
        }
    }

    @objc private func handleDoubleTap() { onDoubleTapTitle?() }
    @objc private func tapPin() { onTogglePin?() }
    @objc private func tapMute() { onToggleMute?() }
    @objc private func tapFreeze() { onToggleFreeze?() }
    @objc private func tapMin() { onToggleMinimize?() }
    @objc private func tapClose() { onClose?() }
}

// MARK: Stage Canvas Controller

@MainActor
final class StageCanvasViewController: UIViewController {
    let stageManager: WindowStageManager
    let workspaceManager: IPAWorkspaceManager

    private var containers: [UUID: FloatingWindowContainerView] = [:]
    private var childControllers: [UUID: UIViewController] = [:]

    init(stageManager: WindowStageManager, workspaceManager: IPAWorkspaceManager) {
        self.stageManager = stageManager
        self.workspaceManager = workspaceManager
        super.init(nibName: nil, bundle: nil)
    }
    required init?(coder: NSCoder) { fatalError() }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        if view.bounds.size != .zero && stageManager.canvasSize != view.bounds.size {
            stageManager.canvasSize = view.bounds.size
        }
    }

    func syncWindows() {
        let validIDs = Set(stageManager.sessions.map(\.id))
        for (id, container) in containers where !validIDs.contains(id) {
            container.removeFromSuperview()
            containers.removeValue(forKey: id)
            if let vc = childControllers.removeValue(forKey: id) {
                vc.willMove(toParent: nil)
                vc.view.removeFromSuperview()
                vc.removeFromParent()
            }
        }

        for session in stageManager.sessions.sorted(by: { $0.zIndex < $1.zIndex }) {
            let container: FloatingWindowContainerView
            if let existing = containers[session.id] {
                container = existing
            } else {
                container = FloatingWindowContainerView(sessionID: session.id, frame: session.frame)
                bindCallbacks(container: container, sessionID: session.id)
                let contentVC = makeContentController(for: session)
                addChild(contentVC)
                container.attachContentView(contentVC.view)
                contentVC.didMove(toParent: self)
                view.addSubview(container)
                containers[session.id] = container
                childControllers[session.id] = contentVC
            }
            container.isHidden = session.isMinimized
            if !session.isMinimized {
                container.frame = session.frame
                view.bringSubviewToFront(container)
            }
            container.applyState(session, isActive: stageManager.activeSessionID == session.id)
            if let webVC = childControllers[session.id] as? IsolatedWebStageController {
                webVC.setMuted(session.isMuted)
                webVC.setFrozen(session.isFrozen)
            }
        }
    }

    func replaceWindowContent(sessionID: UUID, with newVC: UIViewController) {
        guard let container = containers[sessionID] else { return }
        if let oldVC = childControllers.removeValue(forKey: sessionID) {
            oldVC.willMove(toParent: nil)
            oldVC.view.removeFromSuperview()
            oldVC.removeFromParent()
        }
        addChild(newVC)
        container.attachContentView(newVC.view)
        newVC.didMove(toParent: self)
        childControllers[sessionID] = newVC
    }

    func activeWindowViewsForPiP() -> [(view: UIView, isActive: Bool, isFrozen: Bool)] {
        stageManager.visibleSessions.prefix(4).compactMap { s in
            guard let v = containers[s.id] else { return nil }
            return (v, stageManager.activeSessionID == s.id, s.isFrozen)
        }
    }

    private func bindCallbacks(container: FloatingWindowContainerView, sessionID: UUID) {
        container.clampClosure = { [weak self] rect in self?.stageManager.clampFrame(rect) ?? rect }
        container.onFocus = { [weak self] in self?.stageManager.focus(id: sessionID) }
        container.onFrameChanged = { [weak self] rect in self?.stageManager.updateFrame(id: sessionID, frame: rect) }
        container.onDoubleTapTitle = { [weak self] in self?.stageManager.toggleMaximize(id: sessionID) }
        container.onTogglePin = { [weak self] in self?.stageManager.togglePin(id: sessionID) }
        container.onToggleMute = { [weak self] in self?.stageManager.toggleMute(id: sessionID) }
        container.onToggleFreeze = { [weak self] in self?.stageManager.toggleFreeze(id: sessionID) }
        container.onToggleMinimize = { [weak self] in self?.stageManager.toggleMinimize(id: sessionID) }
        container.onClose = { [weak self] in self?.stageManager.close(id: sessionID) }
    }

    private func makeContentController(for session: WindowSessionState) -> UIViewController {
        switch session.content {
        case .webStage(let urlString, _):
            return IsolatedWebStageController(urlString: urlString)
        case .appWorkspace(let appID):
            if let app = workspaceManager.apps.first(where: { $0.id == appID }) {
                let dataFiles = workspaceManager.listDataFiles(for: app)
                let htmlURL = workspaceManager.findEmbeddedHTMLURL(for: app)
                let icon = workspaceManager.iconImage(for: app)
                let view = AppWorkspaceWindowView(
                    app: app,
                    icon: icon,
                    dataFiles: dataFiles,
                    embeddedHTMLURL: htmlURL,
                    onLaunchWeb: { [weak self] urlStr in
                        let vc = IsolatedWebStageController(urlString: urlStr)
                        self?.replaceWindowContent(sessionID: session.id, with: vc)
                    },
                    onLaunchEmbeddedHTML: { [weak self] fileURL in
                        let vc = IsolatedWebStageController(urlString: fileURL.absoluteString, localFileURL: fileURL)
                        self?.replaceWindowContent(sessionID: session.id, with: vc)
                    },
                    onResetData: { [weak workspaceManager] in
                        workspaceManager?.resetAppData(for: app)
                    }
                )
                return UIHostingController(rootView: view)
            }
            return UIHostingController(rootView: Text("Workspace không tồn tại").foregroundStyle(.secondary))
        }
    }
}

struct StageCanvasRepresentable: UIViewControllerRepresentable {
    let controller: StageCanvasViewController
    let revision: Int
    func makeUIViewController(context: Context) -> StageCanvasViewController { controller }
    func updateUIViewController(_ uiViewController: StageCanvasViewController, context: Context) {
        uiViewController.syncWindows()
    }
}

// MARK: Metal Multi-Cam PiP Engine

struct GridCompositorUniforms {
    var layoutMode: UInt32
    var activeCount: UInt32
    var outputWidth: UInt32
    var outputHeight: UInt32
    var borderWidth: UInt32
    var activeSlotIndex: Int32
    var frozenMask: UInt32
    var blackoutMode: UInt32
    var heartbeatPhase: UInt32
}

final class PiPHostLayerView: UIView {
    override class var layerClass: AnyClass { AVSampleBufferDisplayLayer.self }
    var displayLayer: AVSampleBufferDisplayLayer { layer as! AVSampleBufferDisplayLayer }
}

struct PiPHostViewRepresentable: UIViewRepresentable {
    let hostView: PiPHostLayerView
    func makeUIView(context: Context) -> PiPHostLayerView { hostView }
    func updateUIView(_ uiView: PiPHostLayerView, context: Context) {}
}

@MainActor
final class MetalPiPEngine: NSObject, ObservableObject {
    @Published private(set) var isPiPActive = false
    @Published var layoutMode: PiPLayoutMode = .grid2x2
    @Published var resolutionScale: Double = 0.75 { didSet { rebuildOutputPool() } }
    @Published var targetFPS: Int = 10
    @Published var blackoutMode: Bool = false

    let hostView = PiPHostLayerView(frame: CGRect(x: 0, y: 0, width: 2, height: 2))

    private let logStore: StageLogStore
    private let device: MTLDevice?
    private let commandQueue: MTLCommandQueue?
    private var pipelineState: MTLComputePipelineState?
    private var textureCache: CVMetalTextureCache?
    private var pixelBufferPool: CVPixelBufferPool?
    private var pipController: AVPictureInPictureController?

    private let slotWidth = 360
    private let slotHeight = 480
    private var slotTextures: [MTLTexture] = []
    private var slotScratchBuffers: [[UInt8]] = []
    private var heartbeatPhase: UInt32 = 0

    private static let mslSource = """
    #include <metal_stdlib>
    using namespace metal;

    struct GridCompositorUniforms {
        uint layoutMode;
        uint activeCount;
        uint outputWidth;
        uint outputHeight;
        uint borderWidth;
        int activeSlotIndex;
        uint frozenMask;
        uint blackoutMode;
        uint heartbeatPhase;
    };

    inline half4 sampleSlot(uint idx, float2 uv,
                            texture2d<half, access::sample> t0,
                            texture2d<half, access::sample> t1,
                            texture2d<half, access::sample> t2,
                            texture2d<half, access::sample> t3,
                            sampler s) {
        if (idx == 0) return t0.sample(s, uv);
        if (idx == 1) return t1.sample(s, uv);
        if (idx == 2) return t2.sample(s, uv);
        return t3.sample(s, uv);
    }

    kernel void composeMultiWindowGrid(
        texture2d<half, access::sample> tex0 [[texture(0)]],
        texture2d<half, access::sample> tex1 [[texture(1)]],
        texture2d<half, access::sample> tex2 [[texture(2)]],
        texture2d<half, access::sample> tex3 [[texture(3)]],
        texture2d<half, access::write> outTex [[texture(4)]],
        constant GridCompositorUniforms& u [[buffer(0)]],
        uint2 gid [[thread_position_in_grid]]
    ) {
        if (gid.x >= outTex.get_width() || gid.y >= outTex.get_height()) return;

        if (u.blackoutMode == 1) {
            uint corner = u.heartbeatPhase & 3;
            uint px = (corner == 1 || corner == 3) ? (u.outputWidth - 3) : 1;
            uint py = (corner >= 2) ? (u.outputHeight - 3) : 1;
            bool isDot = (gid.x >= px && gid.x < px + 2 && gid.y >= py && gid.y < py + 2);
            outTex.write(isDot ? half4(0.02h, 0.14h, 0.18h, 1.0h) : half4(0.0h, 0.0h, 0.0h, 1.0h), gid);
            return;
        }

        uint cols = (u.layoutMode == 0) ? 1 : 2;
        uint rows = (u.layoutMode == 2) ? 2 : 1;
        uint cellW = max(1u, u.outputWidth / cols);
        uint cellH = max(1u, u.outputHeight / rows);

        uint col = min(cols - 1, gid.x / cellW);
        uint row = min(rows - 1, gid.y / cellH);
        uint slot = row * cols + col;

        uint lx = gid.x - col * cellW;
        uint ly = gid.y - row * cellH;
        uint bw = max(1u, u.borderWidth);
        if (lx < bw || ly < bw || lx + bw >= cellW || ly + bw >= cellH) {
            bool isActive = (int(slot) == u.activeSlotIndex && slot < u.activeCount);
            outTex.write(isActive ? half4(0.0h, 0.55h, 1.0h, 1.0h) : half4(0.16h, 0.16h, 0.18h, 1.0h), gid);
            return;
        }

        if (slot >= u.activeCount) {
            outTex.write(half4(0.04h, 0.04h, 0.05h, 1.0h), gid);
            return;
        }

        float cellAspect = float(cellW) / float(cellH);
        float texAspect = float(tex0.get_width()) / float(max(1u, tex0.get_height()));
        float2 uv = float2(float(lx) / float(cellW), float(ly) / float(cellH));

        if (texAspect > cellAspect) {
            uv.y = (uv.y - 0.5f) * (texAspect / cellAspect) + 0.5f;
        } else {
            uv.x = (uv.x - 0.5f) * (cellAspect / texAspect) + 0.5f;
        }

        if (uv.x < 0.0f || uv.x > 1.0f || uv.y < 0.0f || uv.y > 1.0f) {
            outTex.write(half4(0.04h, 0.04h, 0.05h, 1.0h), gid);
            return;
        }

        constexpr sampler linearSampler(filter::linear, address::clamp_to_edge);
        half4 color = sampleSlot(slot, uv, tex0, tex1, tex2, tex3, linearSampler);
        if ((u.frozenMask & (1u << slot)) != 0u) {
            half lum = dot(color.rgb, half3(0.299h, 0.587h, 0.114h));
            color.rgb = mix(color.rgb, half3(lum), 0.75h) * 0.55h;
        }
        outTex.write(color, gid);
    }
    """

    init(logStore: StageLogStore) {
        self.logStore = logStore
        self.device = MTLCreateSystemDefaultDevice()
        self.commandQueue = device?.makeCommandQueue()
        super.init()
        setupMetal()
        setupPiP()
    }

    private func setupMetal() {
        guard let device else { return }
        do {
            let lib = try device.makeLibrary(source: Self.mslSource, options: nil)
            if let fn = lib.makeFunction(name: "composeMultiWindowGrid") {
                pipelineState = try device.makeComputePipelineState(function: fn)
            }
        } catch {
            logStore.log(.pip, .error, "Metal shader lỗi: \(error.localizedDescription)")
            return
        }
        var cache: CVMetalTextureCache?
        CVMetalTextureCacheCreate(kCFAllocatorDefault, nil, device, nil, &cache)
        textureCache = cache

        let desc = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: .bgra8Unorm, width: slotWidth, height: slotHeight, mipmapped: false)
        desc.usage = [.shaderRead]
        slotTextures = (0..<4).compactMap { _ in device.makeTexture(descriptor: desc) }
        slotScratchBuffers = (0..<4).map { _ in [UInt8](repeating: 0, count: slotWidth * slotHeight * 4) }
        rebuildOutputPool()
    }

    private func setupPiP() {
        hostView.alpha = 0.01
        hostView.isUserInteractionEnabled = false
        hostView.displayLayer.videoGravity = .resizeAspect
        guard AVPictureInPictureController.isPictureInPictureSupported() else { return }
        let source = AVPictureInPictureController.ContentSource(sampleBufferDisplayLayer: hostView.displayLayer, playbackDelegate: self)
        let controller = AVPictureInPictureController(contentSource: source)
        controller.delegate = self
        controller.canStartPictureInPictureAutomaticallyFromInline = true
        pipController = controller
    }

    func rebuildOutputPool() {
        let w = max(240, Int(960.0 * resolutionScale) & ~1)
        let h = max(136, Int(540.0 * resolutionScale) & ~1)
        let poolAttrs: [String: Any] = [kCVPixelBufferPoolMinimumBufferCountKey as String: 3]
        let bufAttrs: [String: Any] = [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
            kCVPixelBufferWidthKey as String: w,
            kCVPixelBufferHeightKey as String: h,
            kCVPixelBufferMetalCompatibilityKey as String: true,
            kCVPixelBufferIOSurfacePropertiesKey as String: [:] as [String: Any]
        ]
        var pool: CVPixelBufferPool?
        CVPixelBufferPoolCreate(kCFAllocatorDefault, poolAttrs as CFDictionary, bufAttrs as CFDictionary, &pool)
        pixelBufferPool = pool
        flushTextureCache()
    }

    func flushTextureCache() {
        if let cache = textureCache { CVMetalTextureCacheFlush(cache, 0) }
    }

    func togglePiP(from canvas: StageCanvasViewController) {
        guard let pipController else { return }
        if pipController.isPictureInPictureActive {
            pipController.stopPictureInPicture()
        } else {
            renderAndEnqueueFrame(from: canvas)
            pipController.startPictureInPicture()
        }
    }

    func renderAndEnqueueFrame(from canvas: StageCanvasViewController) {
        guard let pipelineState, let commandQueue, let textureCache, let pool = pixelBufferPool, slotTextures.count == 4 else { return }
        let windows = canvas.activeWindowViewsForPiP()
        var activeSlot: Int32 = -1
        var frozenMask: UInt32 = 0

        if !blackoutMode {
            for (idx, item) in windows.prefix(4).enumerated() {
                if item.isActive { activeSlot = Int32(idx) }
                if item.isFrozen { frozenMask |= (1 << UInt32(idx)) }
                captureViewIntoSlot(item.view, slotIndex: idx)
            }
        }

        var outPB: CVPixelBuffer?
        guard CVPixelBufferPoolCreatePixelBuffer(kCFAllocatorDefault, pool, &outPB) == kCVReturnSuccess, let pixelBuffer = outPB else { return }
        let w = CVPixelBufferGetWidth(pixelBuffer), h = CVPixelBufferGetHeight(pixelBuffer)
        var cvTex: CVMetalTexture?
        guard CVMetalTextureCacheCreateTextureFromImage(kCFAllocatorDefault, textureCache, pixelBuffer, nil, .bgra8Unorm, w, h, 0, &cvTex) == kCVReturnSuccess,
              let cvTex, let outMTLTex = CVMetalTextureGetTexture(cvTex) else { return }

        heartbeatPhase &+= 1
        var uniforms = GridCompositorUniforms(
            layoutMode: layoutMode.rawValue, activeCount: UInt32(windows.count),
            outputWidth: UInt32(w), outputHeight: UInt32(h), borderWidth: 2,
            activeSlotIndex: activeSlot, frozenMask: frozenMask,
            blackoutMode: blackoutMode ? 1 : 0, heartbeatPhase: heartbeatPhase
        )

        guard let cmdBuf = commandQueue.makeCommandBuffer(), let enc = cmdBuf.makeComputeCommandEncoder() else { return }
        enc.setComputePipelineState(pipelineState)
        for i in 0..<4 { enc.setTexture(slotTextures[i], index: i) }
        enc.setTexture(outMTLTex, index: 4)
        enc.setBytes(&uniforms, length: MemoryLayout<GridCompositorUniforms>.stride, index: 0)
        enc.dispatchThreadgroups(MTLSize(width: (w + 15) / 16, height: (h + 15) / 16, depth: 1), threadsPerThreadgroup: MTLSize(width: 16, height: 16, depth: 1))
        enc.endEncoding()
        cmdBuf.commit()
        cmdBuf.waitUntilCompleted()

        enqueueSampleBuffer(pixelBuffer)
    }

    private func captureViewIntoSlot(_ targetView: UIView, slotIndex: Int) {
        guard slotIndex < slotScratchBuffers.count, targetView.bounds.width > 1, targetView.bounds.height > 1 else { return }
        let w = slotWidth, h = slotHeight, bpr = w * 4
        let cs = CGColorSpaceCreateDeviceRGB()
        let info = CGBitmapInfo.byteOrder32Little.rawValue | CGImageAlphaInfo.premultipliedFirst.rawValue
        autoreleasepool {
            slotScratchBuffers[slotIndex].withUnsafeMutableBytes { raw in
                guard let base = raw.baseAddress,
                      let ctx = CGContext(data: base, width: w, height: h, bitsPerComponent: 8, bytesPerRow: bpr, space: cs, bitmapInfo: info) else { return }
                ctx.setFillColor(UIColor.black.cgColor)
                ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
                ctx.translateBy(x: 0, y: CGFloat(h))
                ctx.scaleBy(x: CGFloat(w) / targetView.bounds.width, y: -CGFloat(h) / targetView.bounds.height)
                targetView.layer.render(in: ctx)
            }
        }
        slotScratchBuffers[slotIndex].withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            slotTextures[slotIndex].replace(region: MTLRegionMake2D(0, 0, w, h), mipmapLevel: 0, withBytes: base, bytesPerRow: bpr)
        }
    }

    private func enqueueSampleBuffer(_ pixelBuffer: CVPixelBuffer) {
        let renderer = hostView.displayLayer.sampleBufferRenderer
        if renderer.status == .failed { renderer.flush() }
        var formatDesc: CMVideoFormatDescription?
        CMVideoFormatDescriptionCreateForImageBuffer(allocator: kCFAllocatorDefault, imageBuffer: pixelBuffer, formatDescriptionOut: &formatDesc)
        guard let formatDesc else { return }
        var timing = CMSampleTimingInfo(duration: CMTime(value: 1, timescale: CMTimeScale(max(1, targetFPS))), presentationTimeStamp: CMClockGetTime(CMClockGetHostTimeClock()), decodeTimeStamp: .invalid)
        var sb: CMSampleBuffer?
        if CMSampleBufferCreateReadyWithImageBuffer(allocator: kCFAllocatorDefault, imageBuffer: pixelBuffer, formatDescription: formatDesc, sampleTiming: &timing, sampleBufferOut: &sb) == noErr,
           let sb, renderer.isReadyForMoreMediaData {
            renderer.enqueue(sb)
        }
    }
}

extension MetalPiPEngine: AVPictureInPictureControllerDelegate, AVPictureInPictureSampleBufferPlaybackDelegate {
    nonisolated func pictureInPictureControllerDidStartPictureInPicture(_ pictureInPictureController: AVPictureInPictureController) {
        Task { @MainActor [weak self] in self?.isPiPActive = true }
    }
    nonisolated func pictureInPictureControllerDidStopPictureInPicture(_ pictureInPictureController: AVPictureInPictureController) {
        Task { @MainActor [weak self] in self?.isPiPActive = false }
    }
    nonisolated func pictureInPictureController(_ pictureInPictureController: AVPictureInPictureController, failedToStartPictureInPictureWithError error: Error) {
        Task { @MainActor [weak self] in self?.isPiPActive = false; self?.logStore.log(.pip, .error, error.localizedDescription) }
    }
    nonisolated func pictureInPictureController(_ pictureInPictureController: AVPictureInPictureController, setPlaying playing: Bool) {}
    nonisolated func pictureInPictureControllerTimeRangeForPlayback(_ pictureInPictureController: AVPictureInPictureController) -> CMTimeRange { CMTimeRange(start: .zero, duration: .positiveInfinity) }
    nonisolated func pictureInPictureControllerIsPlaybackPaused(_ pictureInPictureController: AVPictureInPictureController) -> Bool { false }
    nonisolated func pictureInPictureController(_ pictureInPictureController: AVPictureInPictureController, didTransitionToRenderSize newRenderSize: CMVideoDimensions) {}
    nonisolated func pictureInPictureController(_ pictureInPictureController: AVPictureInPictureController, skipByInterval skipInterval: CMTime, completion completionHandler: @escaping () -> Void) { completionHandler() }
}

// =============================================================================
// MARK: - MODULE 4: AFK GOVERNOR & NATIVE iOS 26 UI (LIVECONTAINER STYLE)
// =============================================================================

final class WeakDisplayLinkProxy: NSObject {
    private let tickHandler: @MainActor () -> Void
    init(tickHandler: @escaping @MainActor () -> Void) { self.tickHandler = tickHandler }
    @objc func handleTick() { Task { @MainActor in tickHandler() } }
}

@MainActor
final class AFKGovernor: ObservableObject {
    @Published var profile = AFKProfile() { didSet { applyProfile() } }
    @Published private(set) var isAFKActive = false
    @Published private(set) var isAudioRunning = false
    @Published private(set) var afkElapsedSeconds: Int = 0
    @Published private(set) var oomSavesCount: Int = 0

    private let telemetry: SystemTelemetryManager
    private let stageManager: WindowStageManager
    private let pipEngine: MetalPiPEngine
    private let canvasController: StageCanvasViewController
    private let logStore: StageLogStore

    private let audioEngine = AVAudioEngine()
    private let playerNode = AVAudioPlayerNode()
    private var silentBuffer: AVAudioPCMBuffer?
    private var displayLink: CADisplayLink?
    private var displayLinkProxy: WeakDisplayLinkProxy?
    private var afkTimerTask: Task<Void, Never>?
    private var isInBackground = false
    private var observers: [NSObjectProtocol] = []

    init(telemetry: SystemTelemetryManager, stageManager: WindowStageManager, pipEngine: MetalPiPEngine, canvasController: StageCanvasViewController, logStore: StageLogStore) {
        self.telemetry = telemetry
        self.stageManager = stageManager
        self.pipEngine = pipEngine
        self.canvasController = canvasController
        self.logStore = logStore
        prepareSilentAudioEngine()
        registerNotifications()
        startRenderCadence()
    }

    func toggleAFK() {
        isAFKActive.toggle()
        if isAFKActive {
            afkElapsedSeconds = 0
            if profile.keepAliveAudioEnabled { startSilentAudio() }
            startAFKTimer()
            logStore.log(.afk, .info, "Bật AFK Governor (\(profile.backgroundTargetFPS) FPS)")
        } else {
            stopAFKTimer()
            stopSilentAudio()
            profile.blackoutOLEDEnabled = false
        }
        applyProfile()
    }

    func handleScenePhase(_ phase: ScenePhase) {
        switch phase {
        case .background:
            isInBackground = true
            if isAFKActive && profile.keepAliveAudioEnabled && !isAudioRunning { startSilentAudio() }
            telemetry.startPolling(intervalSeconds: 3.0)
            updateDisplayLinkRate()
        case .active:
            isInBackground = false
            telemetry.startPolling(intervalSeconds: 1.0)
            updateDisplayLinkRate()
        default: break
        }
    }

    func applyProfile() {
        pipEngine.layoutMode = profile.pipLayoutMode
        pipEngine.blackoutMode = profile.blackoutOLEDEnabled
        if abs(pipEngine.resolutionScale - profile.pipResolutionScale) > 0.01 { pipEngine.resolutionScale = profile.pipResolutionScale }
        pipEngine.targetFPS = isAFKActive ? min(profile.pipTargetFPS, profile.backgroundTargetFPS) : profile.pipTargetFPS
        if isAFKActive {
            if profile.keepAliveAudioEnabled && !isAudioRunning { startSilentAudio() }
            if !profile.keepAliveAudioEnabled && isAudioRunning { stopSilentAudio() }
        }
        updateDisplayLinkRate()
    }

    func evaluateMemoryAndThermalGuard(forceRed: Bool = false) {
        telemetry.refreshSnapshot()
        let tier = forceRed ? .red : telemetry.snapshot.pressureTier
        switch tier {
        case .green:
            stageManager.updateAllEffectiveFPS(currentDesiredFPS())
        case .yellow:
            if pipEngine.resolutionScale > 0.5 { pipEngine.resolutionScale = 0.5 }
            pipEngine.flushTextureCache()
            let t = min(5, currentDesiredFPS())
            stageManager.updateAllEffectiveFPS(t)
            setDisplayLinkFPS(t)
        case .red:
            if pipEngine.resolutionScale > 0.5 { pipEngine.resolutionScale = 0.5 }
            pipEngine.flushTextureCache()
            URLCache.shared.removeAllCachedResponses()
            setDisplayLinkFPS(2)
            stageManager.updateAllEffectiveFPS(2)
            if profile.autoFreezeOnRedRAM, let frozenTitle = stageManager.freezeLowestPriorityWindow() {
                oomSavesCount += 1
                logStore.log(.afk, .warn, "Anti-OOM: Đã đóng băng '\(frozenTitle)'")
            }
        }
    }

    private func currentDesiredFPS() -> Int {
        if telemetry.snapshot.thermal == .critical { return 2 }
        if telemetry.snapshot.thermal == .serious { return min(5, profile.backgroundTargetFPS) }
        if isAFKActive || isInBackground || profile.blackoutOLEDEnabled { return max(1, min(5, profile.backgroundTargetFPS)) }
        return max(1, min(30, profile.pipTargetFPS))
    }

    private func startRenderCadence() {
        let proxy = WeakDisplayLinkProxy { [weak self] in
            guard let self else { return }
            self.evaluateMemoryAndThermalGuard()
            if self.pipEngine.isPiPActive || self.isAFKActive || !self.stageManager.visibleSessions.isEmpty {
                self.pipEngine.renderAndEnqueueFrame(from: self.canvasController)
            }
        }
        displayLinkProxy = proxy
        let link = CADisplayLink(target: proxy, selector: #selector(WeakDisplayLinkProxy.handleTick))
        link.add(to: .main, forMode: .common)
        displayLink = link
        updateDisplayLinkRate()
    }

    private func updateDisplayLinkRate() { setDisplayLinkFPS(currentDesiredFPS()) }

    private func setDisplayLinkFPS(_ fps: Int) {
        let clamped = Float(max(1, min(30, fps)))
        displayLink?.preferredFrameRateRange = CAFrameRateRange(minimum: clamped, maximum: clamped, preferred: clamped)
    }

    private func prepareSilentAudioEngine() {
        guard let format = AVAudioFormat(standardFormatWithSampleRate: 44100, channels: 1),
              let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: 44100) else { return }
        buffer.frameLength = 44100
        if let ch = buffer.floatChannelData?[0] { ch.initialize(repeating: 0.0, count: 44100) }
        silentBuffer = buffer
        audioEngine.attach(playerNode)
        audioEngine.connect(playerNode, to: audioEngine.mainMixerNode, format: format)
        audioEngine.mainMixerNode.outputVolume = 0.0
    }

    private func startSilentAudio() {
        guard let silentBuffer else { return }
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)
            if !audioEngine.isRunning { try audioEngine.start() }
            if !playerNode.isPlaying {
                playerNode.scheduleBuffer(silentBuffer, at: nil, options: .loops)
                playerNode.play()
            }
            isAudioRunning = true
        } catch {
            isAudioRunning = false
            logStore.log(.afk, .error, "Audio Keep-Alive lỗi: \(error.localizedDescription)")
        }
    }

    private func stopSilentAudio() {
        playerNode.stop()
        if audioEngine.isRunning { audioEngine.stop() }
        isAudioRunning = false
    }

    private func startAFKTimer() {
        afkTimerTask?.cancel()
        afkTimerTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                self?.afkElapsedSeconds += 1
            }
        }
    }

    private func stopAFKTimer() { afkTimerTask?.cancel(); afkTimerTask = nil }

    private func registerNotifications() {
        let nc = NotificationCenter.default
        observers.append(nc.addObserver(forName: UIApplication.didReceiveMemoryWarningNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.evaluateMemoryAndThermalGuard(forceRed: true) }
        })
        observers.append(nc.addObserver(forName: AVAudioSession.interruptionNotification, object: nil, queue: .main) { [weak self] note in
            let typeVal = note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt
            Task { @MainActor in
                guard let self, self.isAFKActive, self.profile.keepAliveAudioEnabled else { return }
                if typeVal == AVAudioSession.InterruptionType.ended.rawValue { self.startSilentAudio() }
            }
        })
        observers.append(nc.addObserver(forName: AVAudioSession.routeChangeNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                guard let self, self.isAFKActive, self.profile.keepAliveAudioEnabled, !self.audioEngine.isRunning else { return }
                self.startSilentAudio()
            }
        })
        observers.append(nc.addObserver(forName: AVAudioSession.mediaServicesWereResetNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.prepareSilentAudioEngine()
                if self.isAFKActive && self.profile.keepAliveAudioEnabled { self.startSilentAudio() }
            }
        })
    }
}

// =============================================================================
// MARK: - NATIVE iOS 26 ROOT TABVIEW (LIVECONTAINER LAYOUT)
// =============================================================================

struct RootTabView: View {
    @ObservedObject var logStore: StageLogStore
    @ObservedObject var telemetry: SystemTelemetryManager
    @ObservedObject var bonjourScanner: BonjourPairingScanner
    @ObservedObject var workspace: IPAWorkspaceManager
    @ObservedObject var stageManager: WindowStageManager
    @ObservedObject var pipEngine: MetalPiPEngine
    @ObservedObject var afkGovernor: AFKGovernor
    let canvasController: StageCanvasViewController

    @State private var selectedTab: AppTab = .apps
    @State private var searchText = ""
    @State private var alertMessage: String?

    var body: some View {
        ZStack {
            TabView(selection: $selectedTab) {
                Tab("Stage", systemImage: "macwindow.on.rectangle", value: AppTab.stage) {
                    StageTabView(
                        telemetry: telemetry,
                        stageManager: stageManager,
                        pipEngine: pipEngine,
                        afkGovernor: afkGovernor,
                        canvasController: canvasController
                    ) { err in alertMessage = err }
                }

                Tab("Apps", systemImage: "square.stack.3d.up.fill", value: AppTab.apps) {
                    MyAppsTabView(
                        workspace: workspace,
                        stageManager: stageManager,
                        telemetry: telemetry,
                        pipEngine: pipEngine,
                        canvasController: canvasController,
                        onOpenStage: { selectedTab = .stage },
                        onOpenSettings: { selectedTab = .settings },
                        onError: { err in alertMessage = err }
                    )
                }

                Tab("AFK", systemImage: "wrench.and.screwdriver.fill", value: AppTab.afk) {
                    AFKToolsTabView(
                        afkGovernor: afkGovernor,
                        pipEngine: pipEngine,
                        telemetry: telemetry,
                        logStore: logStore,
                        canvasController: canvasController
                    )
                }

                Tab("Settings", systemImage: "gearshape.fill", value: AppTab.settings) {
                    SettingsTabView(
                        telemetry: telemetry,
                        bonjourScanner: bonjourScanner,
                        logStore: logStore,
                        onError: { err in alertMessage = err }
                    )
                }

                Tab(value: AppTab.search, role: .search) {
                    SearchTabView(
                        workspace: workspace,
                        stageManager: stageManager,
                        searchText: $searchText,
                        onOpenStage: { selectedTab = .stage },
                        onError: { err in alertMessage = err }
                    )
                }
            }

            PiPHostViewRepresentable(hostView: pipEngine.hostView)
                .frame(width: 2, height: 2)
                .allowsHitTesting(false)

            if afkGovernor.profile.blackoutOLEDEnabled {
                BlackoutOLEDOverlay(
                    ramMB: telemetry.snapshot.memory.availableMB,
                    windowCount: stageManager.sessions.count,
                    afkSeconds: afkGovernor.afkElapsedSeconds
                ) {
                    afkGovernor.profile.blackoutOLEDEnabled = false
                }
            }
        }
        .preferredColorScheme(.dark)
        .onOpenURL { url in
            handleIncomingFileURL(url)
        }
        .alert("AetherStage", isPresented: Binding(get: { alertMessage != nil }, set: { if !$0 { alertMessage = nil } })) {
            Button("Đóng", role: .cancel) {}
        } message: {
            Text(alertMessage ?? "")
        }
    }

    private func handleIncomingFileURL(_ url: URL) {
        let ext = url.pathExtension.lowercased()
        if ext == "mobiledevicepairing" || ext == "plist" {
            selectedTab = .settings
            do {
                try telemetry.importPairingFile(url: url, deleteSourceAfter: false)
            } catch {
                alertMessage = error.localizedDescription
            }
        } else if ext == "ipa" || ext == "zip" {
            selectedTab = .apps
            Task {
                do {
                    _ = try await workspace.importIPA(from: url, deleteSourceAfter: false)
                } catch {
                    alertMessage = error.localizedDescription
                }
            }
        }
    }
}

// MARK: Tab 2 — My Apps (LiveContainer Style + Hidden Mach-O Screen)

struct MyAppsTabView: View {
    @ObservedObject var workspace: IPAWorkspaceManager
    @ObservedObject var stageManager: WindowStageManager
    @ObservedObject var telemetry: SystemTelemetryManager
    @ObservedObject var pipEngine: MetalPiPEngine
    let canvasController: StageCanvasViewController
    let onOpenStage: () -> Void
    let onOpenSettings: () -> Void
    let onError: (String) -> Void

    @State private var showIPAPicker = false
    @State private var showAddWebAlert = false
    @State private var showHelpSheet = false
    @State private var webURLDraft = "https://github.com"
    @State private var webTitleDraft = ""

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(spacing: 14) {
                    if workspace.isImporting {
                        HStack(spacing: 12) {
                            ProgressView()
                            Text(workspace.importStatusText.isEmpty ? "Đang giải nén IPA..." : workspace.importStatusText)
                                .font(.subheadline)
                                .lineLimit(2)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .background(Color(white: 0.14), in: RoundedRectangle(cornerRadius: 22, style: .continuous))
                    }

                    if workspace.apps.isEmpty && !workspace.isImporting {
                        ContentUnavailableView {
                            Label("Chưa có ứng dụng", systemImage: "square.stack.3d.up")
                        } description: {
                            Text("Bấm dấu + góc trên bên trái để nhập tệp .ipa (hoặc mở Tệp -> Chia sẻ sang AetherStage).")
                        } actions: {
                            Button("Nhập tệp .IPA") { showIPAPicker = true }
                                .buttonStyle(.borderedProminent)
                        }
                        .padding(.top, 48)
                    } else {
                        ForEach(workspace.apps) { app in
                            LiveAppCardRow(
                                app: app,
                                icon: workspace.iconImage(for: app),
                                onRun: {
                                    do {
                                        try stageManager.openAppWorkspace(app: app)
                                        onOpenStage()
                                    } catch { onError(error.localizedDescription) }
                                },
                                onResetData: { workspace.resetAppData(for: app) },
                                onDelete: { workspace.deleteApp(app) }
                            )
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 24)
            }
            .background(Color.black)
            .navigationTitle("My Apps")
            .navigationBarTitleDisplayMode(.large)
            .toolbar {
                ToolbarItemGroup(placement: .topBarLeading) {
                    Button { showIPAPicker = true } label: {
                        Image(systemName: "plus")
                    }

                    Button { showHelpSheet = true } label: {
                        Image(systemName: "questionmark")
                    }
                }

                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button { showAddWebAlert = true } label: {
                        Image(systemName: "link")
                    }

                    Button {
                        pipEngine.togglePiP(from: canvasController)
                    } label: {
                        Image(systemName: pipEngine.isPiPActive ? "pip.exit" : "pip.enter")
                    }
                }
            }
            .sheet(isPresented: $showIPAPicker) {
                NativeDocumentPicker(
                    contentTypes: [.item],
                    onPicked: { ownedURL in
                        Task {
                            do {
                                _ = try await workspace.importIPA(from: ownedURL, deleteSourceAfter: true)
                            } catch {
                                onError(error.localizedDescription)
                            }
                        }
                    },
                    onError: onError
                )
                .ignoresSafeArea()
            }
            .alert("Mở Web Stage mới", isPresented: $showAddWebAlert) {
                TextField("URL (VD: https://...)", text: $webURLDraft)
                TextField("Tên cửa sổ (tùy chọn)", text: $webTitleDraft)
                Button("Mở") {
                    do {
                        try stageManager.openWebStage(urlString: webURLDraft, title: webTitleDraft)
                        onOpenStage()
                    } catch { onError(error.localizedDescription) }
                }
                Button("Hủy", role: .cancel) {}
            }
            .sheet(isPresented: $showHelpSheet) {
                NavigationStack {
                    List {
                        Section("Trạng thái hiện tại") {
                            LabeledContent("RAM Khả dụng", value: String(format: "%.0f MB", telemetry.snapshot.memory.availableMB))
                            LabeledContent("Footprint", value: String(format: "%.0f MB", telemetry.snapshot.memory.footprintMB))
                            LabeledContent("Tunnel", value: telemetry.snapshot.tunnelState.badgeText)
                            LabeledContent("Cửa sổ đang mở", value: "\(stageManager.sessions.count)/4")
                        }
                        Section("Hướng dẫn nhanh") {
                            Text("• Bấm dấu + góc trái để chọn tệp .ipa trực tiếp từ ứng dụng Tệp.")
                            Text("• Bấm biểu tượng mắt xích góc phải để mở cửa sổ Web Stage độc lập.")
                            Text("• Bấm Run trên từng thẻ app để mở trong tab Stage, nhấn giữ thẻ để Reset Data hoặc xóa.")
                            Text("• Vào tab Settings để nhập tệp .mobiledevicepairing và quét dịch vụ ghép nối cục bộ.")
                        }
                    }
                    .navigationTitle("AetherStage Info")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Xong") { showHelpSheet = false } } }
                }
            }
        }
    }
}

struct LiveAppCardRow: View {
    let app: InstalledIPAApp
    let icon: UIImage?
    let onRun: () -> Void
    let onResetData: () -> Void
    let onDelete: () -> Void

    private var palette: (card: Color, button: Color) {
        if let icon { return icon.dominantCardPalette() }
        let hash = abs(app.bundleID.hashValue)
        let hue = Double(hash % 360) / 360.0
        return (
            Color(hue: hue, saturation: 0.45, brightness: 0.30),
            Color(hue: hue, saturation: 0.45, brightness: 0.56)
        )
    }

    var body: some View {
        HStack(spacing: 14) {
            Group {
                if let icon {
                    Image(uiImage: icon)
                        .resizable()
                        .scaledToFill()
                } else {
                    ZStack {
                        Color.white.opacity(0.14)
                        Image(systemName: "app.fill")
                            .font(.system(size: 28))
                            .foregroundStyle(.white)
                    }
                }
            }
            .frame(width: 60, height: 60)
            .clipShape(RoundedRectangle(cornerRadius: 15, style: .continuous))

            VStack(alignment: .leading, spacing: 3) {
                Text(app.displayName)
                    .font(.system(size: 18, weight: .bold))
                    .foregroundStyle(.white)
                    .lineLimit(1)

                Text("\(app.version) - \(app.bundleID)")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(.white.opacity(0.82))
                    .lineLimit(1)

                Text(app.id.uuidString)
                    .font(.system(size: 10, weight: .regular, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.62))
                    .lineLimit(2)
            }

            Spacer(minLength: 8)

            Button(action: onRun) {
                Text("Run")
                    .font(.system(size: 15, weight: .bold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 22)
                    .padding(.vertical, 9)
                    .background(palette.button, in: Capsule())
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .background(palette.card, in: RoundedRectangle(cornerRadius: 26, style: .continuous))
        .contextMenu {
            Button { onRun() } label: { Label("Mở trong Stage", systemImage: "play.fill") }
            Button { onResetData() } label: { Label("Reset /Data Sandbox", systemImage: "arrow.counterclockwise") }
            Button(role: .destructive) { onDelete() } label: { Label("Xóa ứng dụng", systemImage: "trash") }
        }
    }
}

// MARK: Tab 1 — Multi-Window Stage

struct StageTabView: View {
    @ObservedObject var telemetry: SystemTelemetryManager
    @ObservedObject var stageManager: WindowStageManager
    @ObservedObject var pipEngine: MetalPiPEngine
    @ObservedObject var afkGovernor: AFKGovernor
    let canvasController: StageCanvasViewController
    let onError: (String) -> Void

    @State private var showAddWebAlert = false
    @State private var webURLDraft = "https://github.com"
    @State private var webTitleDraft = ""

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if !stageManager.minimizedSessions.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(stageManager.minimizedSessions) { s in
                                Button {
                                    stageManager.restoreAndFocus(id: s.id)
                                } label: {
                                    Label(s.title, systemImage: "macwindow")
                                        .font(.caption.bold())
                                }
                                .buttonStyle(.bordered)
                                .buttonBorderShape(.capsule)
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 6)
                    }
                }

                ZStack {
                    StageCanvasRepresentable(controller: canvasController, revision: stageManager.revision)
                    if stageManager.visibleSessions.isEmpty {
                        ContentUnavailableView {
                            Label("Stage trống", systemImage: "macwindow.on.rectangle")
                        } description: {
                            Text("Bấm Run ở tab Apps hoặc bấm + ở trên để mở tới 4 cửa sổ song song.")
                        } actions: {
                            Button("Mở Web Stage") { showAddWebAlert = true }
                                .buttonStyle(.borderedProminent)
                        }
                    }
                }
            }
            .background(Color.black)
            .navigationTitle("Stage (\(stageManager.sessions.count)/4)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .topBarLeading) {
                    Button { showAddWebAlert = true } label: { Image(systemName: "plus") }
                    Menu {
                        ForEach(StageLayoutPreset.allCases) { p in
                            Button(p.rawValue) { stageManager.applyLayout(p) }
                        }
                    } label: {
                        Image(systemName: "square.grid.2x2")
                    }
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Text(String(format: "%.0fMB", telemetry.snapshot.memory.availableMB))
                        .font(.caption.monospacedDigit().bold())
                        .foregroundStyle(telemetry.snapshot.pressureTier.color)
                    Button {
                        pipEngine.togglePiP(from: canvasController)
                    } label: {
                        Image(systemName: pipEngine.isPiPActive ? "pip.exit" : "pip.enter")
                    }
                }
            }
            .alert("Mở Web Stage mới", isPresented: $showAddWebAlert) {
                TextField("URL", text: $webURLDraft)
                TextField("Tên cửa sổ", text: $webTitleDraft)
                Button("Mở") {
                    do { try stageManager.openWebStage(urlString: webURLDraft, title: webTitleDraft) }
                    catch { onError(error.localizedDescription) }
                }
                Button("Hủy", role: .cancel) {}
            }
        }
    }
}

// MARK: Tab 3 — AFK Governor, PiP Multi-Cam & Console

struct AFKToolsTabView: View {
    @ObservedObject var afkGovernor: AFKGovernor
    @ObservedObject var pipEngine: MetalPiPEngine
    @ObservedObject var telemetry: SystemTelemetryManager
    @ObservedObject var logStore: StageLogStore
    let canvasController: StageCanvasViewController

    var body: some View {
        NavigationStack {
            List {
                Section("AFK Governor 3 Lớp") {
                    Button {
                        afkGovernor.toggleAFK()
                    } label: {
                        Label(
                            afkGovernor.isAFKActive ? "Tắt chế độ Treo AFK" : "Bật chế độ Treo AFK Siêu Lâu",
                            systemImage: afkGovernor.isAFKActive ? "stop.circle.fill" : "moon.stars.fill"
                        )
                    }
                    .foregroundStyle(afkGovernor.isAFKActive ? .red : .blue)

                    Toggle("Silent PCM Audio Keep-Alive", isOn: $afkGovernor.profile.keepAliveAudioEnabled)
                    Stepper("Khóa FPS nền: \(afkGovernor.profile.backgroundTargetFPS) FPS", value: $afkGovernor.profile.backgroundTargetFPS, in: 1...5)
                    Toggle("Auto-Freeze cửa sổ khi RAM Đỏ", isOn: $afkGovernor.profile.autoFreezeOnRedRAM)

                    Button {
                        if !afkGovernor.isAFKActive { afkGovernor.toggleAFK() }
                        afkGovernor.profile.blackoutOLEDEnabled = true
                    } label: {
                        Label("Bật màn hình Blackout OLED", systemImage: "iphone.slash")
                    }
                }

                Section("Metal Multi-Cam PiP") {
                    Button {
                        pipEngine.togglePiP(from: canvasController)
                    } label: {
                        Label(pipEngine.isPiPActive ? "Dừng cửa sổ nổi PiP" : "Khởi chạy cửa sổ nổi PiP", systemImage: pipEngine.isPiPActive ? "pip.exit" : "pip.enter")
                    }

                    Picker("Lưới ghép", selection: $afkGovernor.profile.pipLayoutMode) {
                        ForEach(PiPLayoutMode.allCases) { m in Text(m.label).tag(m) }
                    }
                    .pickerStyle(.segmented)

                    Picker("Độ phân giải", selection: $afkGovernor.profile.pipResolutionScale) {
                        Text("0.5x").tag(0.5)
                        Text("0.75x").tag(0.75)
                        Text("1.0x").tag(1.0)
                    }
                    .pickerStyle(.segmented)

                    Stepper("FPS khi mở app: \(afkGovernor.profile.pipTargetFPS) FPS", value: $afkGovernor.profile.pipTargetFPS, in: 1...30)
                }

                Section("Jetsam & Telemetry") {
                    LabeledContent("RAM Khả dụng", value: String(format: "%.1f MB", telemetry.snapshot.memory.availableMB))
                    LabeledContent("Phys Footprint", value: String(format: "%.1f MB", telemetry.snapshot.memory.footprintMB))
                    LabeledContent("Áp lực bộ nhớ", value: telemetry.snapshot.pressureTier.rawValue)
                    LabeledContent("Nhiệt độ", value: telemetry.snapshot.thermal.rawValue)
                    LabeledContent("Audio Engine", value: afkGovernor.isAudioRunning ? "Đang chạy" : "Dừng")
                    LabeledContent("Số lần cứu OOM", value: "\(afkGovernor.oomSavesCount)")
                }

                Section("Console Logs (\(logStore.entries.count))") {
                    NavigationLink("Mở bảng Console Logs") {
                        ConsoleLogDetailView(logStore: logStore)
                    }
                }
            }
            .navigationTitle("AFK & PiP")
        }
    }
}

struct ConsoleLogDetailView: View {
    @ObservedObject var logStore: StageLogStore
    @State private var selectedSub: StageLogSubsystem?
    @State private var filterText = ""

    private var filtered: [StageLogEntry] {
        logStore.entries.reversed().filter { e in
            (selectedSub == nil || e.subsystem == selectedSub) &&
            (filterText.isEmpty || e.message.localizedCaseInsensitiveContains(filterText))
        }
    }

    var body: some View {
        List(filtered) { e in
            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text("[\(e.subsystem.rawValue)]").font(.caption2.monospaced().bold()).foregroundStyle(e.severity.color)
                    Spacer()
                    Text(e.timestamp, style: .time).font(.caption2.monospaced()).foregroundStyle(.secondary)
                }
                Text(e.message).font(.system(size: 11, design: .monospaced))
            }
        }
        .searchable(text: $filterText, prompt: "Lọc log...")
        .navigationTitle("Console")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button("Copy") { UIPasteboard.general.string = logStore.exportPlainText() }
                Button("Clear", role: .destructive) { logStore.clear() }
            }
        }
    }
}

// MARK: Tab 4 — Settings (Pairing, Fixed Bonjour Discovery & Tunnel)

struct SettingsTabView: View {
    @ObservedObject var telemetry: SystemTelemetryManager
    @ObservedObject var bonjourScanner: BonjourPairingScanner
    @ObservedObject var logStore: StageLogStore
    let onError: (String) -> Void

    @State private var showPairingPicker = false
    @State private var hostText = ""
    @State private var portText = ""
    @State private var useTLS = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Button {
                        bonjourScanner.toggleScan()
                    } label: {
                        HStack {
                            Label(
                                bonjourScanner.isScanning ? "Dừng quét dịch vụ ghép nối" : "Quét Remote Pairing (Bonjour)",
                                systemImage: bonjourScanner.isScanning ? "stop.circle" : "antenna.radiowaves.left.and.right"
                            )
                            Spacer()
                            if bonjourScanner.isScanning { ProgressView() }
                        }
                    }

                    Button {
                        if let url = URL(string: UIApplication.openSettingsURLString) {
                            UIApplication.shared.open(url)
                        }
                    } label: {
                        Label("Mở ứng dụng Cài đặt iPhone", systemImage: "gear")
                    }

                    Text(bonjourScanner.statusText)
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    ForEach(bonjourScanner.discoveredServices) { svc in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(svc.name).font(.subheadline.bold())
                            Text("\(svc.type) • \(svc.domain)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text("Remote Pairing Discovery (iOS 17–26)")
                } footer: {
                    Text("Chỉ quét dịch vụ _remotepairing._tcp trên mạng nội bộ/LocalDevVPN để tránh lỗi mDNS -65569. Để ghép nối tệp Pairing, tạo tệp .mobiledevicepairing 1 lần trên máy tính rồi nhập ở mục bên dưới.")
                }

                Section("Loopback / LocalDevVPN Tunnel") {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack {
                            ForEach(TunnelEndpointConfig.presets, id: \.presetName) { preset in
                                Button(preset.presetName) {
                                    hostText = preset.host
                                    portText = "\(preset.port)"
                                    useTLS = preset.useTLS
                                    telemetry.saveTunnelConfig(preset)
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    }
                    TextField("Host (IPv4 / IPv6)", text: $hostText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Port", text: $portText).keyboardType(.numberPad)
                    Toggle("Bật TLS", isOn: $useTLS)
                    Toggle("Heartbeat định kỳ", isOn: Binding(
                        get: { telemetry.heartbeatEnabled },
                        set: { telemetry.setHeartbeat(enabled: $0) }
                    ))
                    HStack {
                        Button("Kiểm tra kết nối ngay") {
                            let port = UInt16(portText) ?? 62078
                            telemetry.saveTunnelConfig(TunnelEndpointConfig(host: hostText, port: port, useTLS: useTLS, presetName: "Custom"))
                            Task { await telemetry.probeTunnelOnce() }
                        }
                        Spacer()
                        Text(telemetry.snapshot.tunnelState.badgeText)
                            .font(.caption.monospaced().bold())
                            .foregroundStyle(telemetry.snapshot.tunnelState.color)
                    }
                }

                Section("Hồ sơ Pairing trong Keychain (\(telemetry.pairingProfiles.count))") {
                    Button { showPairingPicker = true } label: {
                        Label("Nhập tệp .mobiledevicepairing", systemImage: "doc.badge.plus")
                    }
                    ForEach(telemetry.pairingProfiles) { p in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(p.label).font(.headline)
                                Spacer()
                                if telemetry.activeProfileID == p.id {
                                    Text("ACTIVE").font(.caption2.bold()).foregroundStyle(.blue)
                                }
                            }
                            Text("UDID: \(p.udid)").font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary)
                            Text("HostCert: \(p.hostCertSubject) • \(p.privateKeyFormat)").font(.caption2).foregroundStyle(.secondary)
                            Text("SHA256: \(p.hostCertSHA256.prefix(35))...").font(.system(size: 9, design: .monospaced)).foregroundStyle(.secondary)
                        }
                        .contentShape(Rectangle())
                        .onTapGesture { telemetry.activeProfileID = p.id }
                        .swipeActions {
                            Button("Xóa", role: .destructive) { telemetry.deletePairingProfile(p) }
                        }
                    }
                }
            }
            .navigationTitle("Settings")
            .onAppear {
                hostText = telemetry.tunnelConfig.host
                portText = "\(telemetry.tunnelConfig.port)"
                useTLS = telemetry.tunnelConfig.useTLS
            }
            .onDisappear {
                if bonjourScanner.isScanning { bonjourScanner.stop() }
            }
            .sheet(isPresented: $showPairingPicker) {
                NativeDocumentPicker(
                    contentTypes: [.item],
                    onPicked: { ownedURL in
                        do {
                            try telemetry.importPairingFile(url: ownedURL, deleteSourceAfter: true)
                        } catch {
                            onError(error.localizedDescription)
                        }
                    },
                    onError: onError
                )
                .ignoresSafeArea()
            }
        }
    }
}

// MARK: Tab 5 — Native Separated Search Tab (role: .search)

struct SearchTabView: View {
    @ObservedObject var workspace: IPAWorkspaceManager
    @ObservedObject var stageManager: WindowStageManager
    @Binding var searchText: String
    let onOpenStage: () -> Void
    let onError: (String) -> Void

    private var matchingApps: [InstalledIPAApp] {
        guard !searchText.isEmpty else { return workspace.apps }
        return workspace.apps.filter {
            $0.displayName.localizedCaseInsensitiveContains(searchText) ||
            $0.bundleID.localizedCaseInsensitiveContains(searchText)
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(spacing: 14) {
                    ForEach(matchingApps) { app in
                        LiveAppCardRow(
                            app: app,
                            icon: workspace.iconImage(for: app),
                            onRun: {
                                do {
                                    try stageManager.openAppWorkspace(app: app)
                                    onOpenStage()
                                } catch { onError(error.localizedDescription) }
                            },
                            onResetData: { workspace.resetAppData(for: app) },
                            onDelete: { workspace.deleteApp(app) }
                        )
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
            }
            .background(Color.black)
            .navigationTitle("Search")
            .searchable(text: $searchText, prompt: "Tìm ứng dụng hoặc Bundle ID...")
        }
    }
}

// MARK: Blackout OLED Overlay

struct BlackoutOLEDOverlay: View {
    let ramMB: Double
    let windowCount: Int
    let afkSeconds: Int
    let onUnlock: () -> Void

    @State private var offset = CGSize.zero
    @State private var holdProgress: CGFloat = 0
    @State private var holdTask: Task<Void, Never>?
    @State private var shiftTask: Task<Void, Never>?

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            VStack(spacing: 8) {
                Text(Date(), style: .time)
                    .font(.system(size: 34, weight: .ultraLight, design: .rounded))
                    .monospacedDigit()
                Text(String(format: "AFK %02d:%02d • RAM %.0fMB • %d WIN", afkSeconds / 60, afkSeconds % 60, ramMB, windowCount))
                    .font(.caption.monospacedDigit())
                ZStack {
                    Circle().stroke(Color.white.opacity(0.14), lineWidth: 3).frame(width: 48, height: 48)
                    Circle().trim(from: 0, to: holdProgress).stroke(Color.white, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        .rotationEffect(.degrees(-90)).frame(width: 48, height: 48)
                    Text("2s").font(.caption2)
                }
                .padding(.top, 6)
                Text("Nhấn giữ 2 giây để mở khóa").font(.caption2)
            }
            .foregroundStyle(Color.white.opacity(0.24))
            .offset(offset)
        }
        .contentShape(Rectangle())
        .gesture(
            DragGesture(minimumDistance: 0)
                .onChanged { _ in
                    guard holdTask == nil else { return }
                    holdTask = Task {
                        for step in 1...40 {
                            try? await Task.sleep(nanoseconds: 50_000_000)
                            if Task.isCancelled { return }
                            holdProgress = CGFloat(step) / 40.0
                        }
                        onUnlock()
                    }
                }
                .onEnded { _ in
                    holdTask?.cancel()
                    holdTask = nil
                    holdProgress = 0
                }
        )
        .onAppear {
            shiftTask = Task {
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 30_000_000_000)
                    offset = CGSize(width: CGFloat.random(in: -70...70), height: CGFloat.random(in: -140...140))
                }
            }
        }
        .onDisappear {
            holdTask?.cancel()
            shiftTask?.cancel()
        }
    }
}

// MARK: App Entry Point

@main
struct AetherStageApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var container = AppContainer()

    var body: some Scene {
        WindowGroup {
            RootTabView(
                logStore: container.logStore,
                telemetry: container.telemetry,
                bonjourScanner: container.bonjourScanner,
                workspace: container.workspace,
                stageManager: container.stageManager,
                pipEngine: container.pipEngine,
                afkGovernor: container.afkGovernor,
                canvasController: container.canvasController
            )
            .onChange(of: scenePhase) { _, newPhase in
                container.afkGovernor.handleScenePhase(newPhase)
            }
        }
    }
}

@MainActor
final class AppContainer: ObservableObject {
    let logStore: StageLogStore
    let telemetry: SystemTelemetryManager
    let bonjourScanner: BonjourPairingScanner
    let workspace: IPAWorkspaceManager
    let stageManager: WindowStageManager
    let canvasController: StageCanvasViewController
    let pipEngine: MetalPiPEngine
    let afkGovernor: AFKGovernor

    init() {
        let logs = StageLogStore()
        let tel = SystemTelemetryManager(logStore: logs)
        let bonjour = BonjourPairingScanner(logStore: logs)
        let ws = IPAWorkspaceManager(logStore: logs)
        let stage = WindowStageManager(logStore: logs)
        let canvas = StageCanvasViewController(stageManager: stage, workspaceManager: ws)
        let pip = MetalPiPEngine(logStore: logs)
        let afk = AFKGovernor(telemetry: tel, stageManager: stage, pipEngine: pip, canvasController: canvas, logStore: logs)

        self.logStore = logs
        self.telemetry = tel
        self.bonjourScanner = bonjour
        self.workspace = ws
        self.stageManager = stage
        self.canvasController = canvas
        self.pipEngine = pip
        self.afkGovernor = afk
        logs.log(.system, .info, "AetherStage v1.0.2 đã khởi tạo.")
    }
}
