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
// MARK: - iOS 26 LIQUID GLASS DESIGN SYSTEM
// =============================================================================

struct LiquidGlassModifier<S: InsettableShape>: ViewModifier {
    let shape: S
    let tint: Color
    let material: Material
    let elevation: CGFloat

    func body(content: Content) -> some View {
        content
            .background(material, in: shape)
            .overlay {
                shape
                    .fill(
                        LinearGradient(
                            colors: [
                                Color.white.opacity(0.16),
                                Color.white.opacity(0.03),
                                Color.clear,
                                tint.opacity(0.08)
                            ],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                    .allowsHitTesting(false)
            }
            .overlay {
                shape
                    .strokeBorder(
                        LinearGradient(
                            colors: [
                                Color.white.opacity(0.45),
                                Color.white.opacity(0.12),
                                tint.opacity(0.32)
                            ],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ),
                        lineWidth: 0.9
                    )
                    .allowsHitTesting(false)
            }
            .shadow(color: Color.black.opacity(0.42), radius: elevation, x: 0, y: elevation * 0.55)
    }
}

extension View {
    func liquidGlass<S: InsettableShape>(
        in shape: S,
        tint: Color = .white,
        material: Material = .ultraThinMaterial,
        elevation: CGFloat = 16
    ) -> some View {
        modifier(LiquidGlassModifier(shape: shape, tint: tint, material: material, elevation: elevation))
    }
}

struct GlassPressButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.94 : 1.0)
            .opacity(configuration.isPressed ? 0.85 : 1.0)
            .animation(.spring(response: 0.24, dampingFraction: 0.72), value: configuration.isPressed)
    }
}

struct LiquidGlassAmbientCanvas: View {
    var body: some View {
        ZStack {
            LinearGradient(
                colors: [
                    Color(red: 0.03, green: 0.05, blue: 0.10),
                    Color(red: 0.02, green: 0.03, blue: 0.06),
                    Color(red: 0.01, green: 0.02, blue: 0.04)
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            RadialGradient(
                colors: [Color.cyan.opacity(0.20), Color.clear],
                center: .topLeading,
                startRadius: 20,
                endRadius: 340
            )
            RadialGradient(
                colors: [Color.indigo.opacity(0.24), Color.clear],
                center: .bottomTrailing,
                startRadius: 30,
                endRadius: 380
            )
            RadialGradient(
                colors: [Color.blue.opacity(0.12), Color.clear],
                center: .center,
                startRadius: 10,
                endRadius: 280
            )
        }
        .ignoresSafeArea()
    }
}

enum HapticFeedback {
    @MainActor static func light() {
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
    }
    @MainActor static func soft() {
        UIImpactFeedbackGenerator(style: .soft).impactOccurred()
    }
}

// =============================================================================
// MARK: - MODULE 1: MODELS, KEYCHAIN VAULT, PAIRING PARSER & SYSTEM TELEMETRY
// =============================================================================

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
        case .failed: return "OFF"
        }
    }

    var color: Color {
        switch self {
        case .idle: return .secondary
        case .probing: return .yellow
        case .connected: return .cyan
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
    case ipaInspector(appID: UUID)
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
    case macho = "MACHO"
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
        case .info: return .cyan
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
        case .invalidMachO(let m): return "Mach-O lỗi: \(m)"
        case .ipaExtractionFailed(let m): return "Giải nén IPA lỗi: \(m)"
        case .maxWindowsReached: return "Đã đạt tối đa 4 cửa sổ song song."
        }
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

// MARK: Pairing File Parser (XML / Binary Plist + X.509 Verification)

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

    func importPairingFile(url: URL) throws {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        let data = try Data(contentsOf: url)
        let label = url.deletingPathExtension().lastPathComponent
        let profile = try PairingFileParser.parse(data: data, defaultLabel: label)
        try KeychainVault.save(data: data, account: "pairing_raw_\(profile.id.uuidString)")
        pairingProfiles.insert(profile, at: 0)
        activeProfileID = profile.id
        persistProfiles()
        logStore.log(.pairing, .info, "Đã nhập Pairing \(profile.label) | UDID \(profile.udid.prefix(10))... | Key \(profile.privateKeyFormat)")
    }

    func deletePairingProfile(_ profile: PairingProfile) {
        KeychainVault.delete(account: "pairing_raw_\(profile.id.uuidString)")
        pairingProfiles.removeAll { $0.id == profile.id }
        if activeProfileID == profile.id { activeProfileID = pairingProfiles.first?.id }
        persistProfiles()
        logStore.log(.pairing, .warn, "Đã xóa Pairing \(profile.label) khỏi Keychain.")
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
            logStore.log(.tunnel, .warn, "Tunnel \(cfg.host):\(cfg.port) thất bại: \(reason)")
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
// MARK: - MODULE 2: MACH-O 64-BIT INSPECTOR & IPA WORKSPACE MANAGER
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
        if magic == kMH_MAGIC_64 {
            return (data, false, "arm64")
        }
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
                    guard start >= 0, end <= data.count, size >= 32 else {
                        throw AetherError.invalidMachO("Slice ARM64 vượt biên file.")
                    }
                    let subName = (subtype & 0xFF) == 2 ? "arm64e" : "arm64"
                    return (data.subdata(in: start..<end), true, subName)
                }
            }
            throw AetherError.invalidMachO("Không tìm thấy slice ARM64 trong Fat binary.")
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
                    guard start >= 0, end <= data.count, size >= 32 else {
                        throw AetherError.invalidMachO("Slice ARM64 (64-bit) vượt biên.")
                    }
                    return (data.subdata(in: start..<end), true, "arm64")
                }
            }
            throw AetherError.invalidMachO("Không tìm thấy slice ARM64 trong Fat64.")
        }
        throw AetherError.invalidMachO(String(format: "Magic không phải Mach-O 64-bit (0x%08X).", magic))
    }

    private static func parseThinMachO64(data: Data, path: String, isFat: Bool, archName: String) throws -> MachOInspectionReport {
        let headerSize = MemoryLayout<mach_header_64>.size
        guard data.count >= headerSize else { throw AetherError.invalidMachO("Header 64-bit bị thiếu.") }
        let header = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 0, as: mach_header_64.self) }
        guard header.magic == kMH_MAGIC_64 else { throw AetherError.invalidMachO("Slice không phải MH_MAGIC_64.") }

        let cmdsEnd = headerSize + Int(header.sizeofcmds)
        guard cmdsEnd <= data.count else { throw AetherError.invalidMachO("sizeofcmds vượt kích thước file.") }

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
                        let sectName = extractFixed16(sect.sectname)
                        if sectName == "__objc_classname" {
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
                    let bytes = (0..<16).map { data[cursor + 8 + $0] }
                    let u = UUID(uuid: (
                        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
                    ))
                    uuidString = u.uuidString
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
            case kLC_CODE_SIGNATURE:
                hasCodeSignature = true
            case kLC_MAIN:
                hasEntryPoint = true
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
            default:
                break
            }
            cursor += cmdsize
        }

        let fileTypeName: String = {
            switch header.filetype {
            case 2: return "MH_EXECUTE"
            case 6: return "MH_DYLIB"
            case 8: return "MH_BUNDLE"
            default: return "TYPE_\(header.filetype)"
            }
        }()

        return MachOInspectionReport(
            binaryPath: path,
            isFatUniversal: isFat,
            extractedArch: archName,
            fileTypeName: fileTypeName,
            uuidString: uuidString,
            minOS: minOS,
            sdkVersion: sdkVersion,
            isEncrypted: isEncrypted,
            hasCodeSignature: hasCodeSignature,
            hasEntryPoint: hasEntryPoint,
            binarySizeBytes: data.count,
            segments: segments,
            linkedDylibs: dylibs,
            rpaths: rpaths,
            objcClassSample: objcClasses,
            totalObjcClassCount: totalObjcClasses
        )
    }

    private static func extractFixed16<T>(_ tuple: T) -> String {
        withUnsafeBytes(of: tuple) { raw in
            let valid = raw.prefix { $0 != 0 }
            return String(decoding: valid, as: UTF8.self)
        }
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
                    if sample.count < limit {
                        sample.append(String(decoding: current, as: UTF8.self))
                    }
                    current.removeAll(keepingCapacity: true)
                }
            } else {
                current.append(b)
            }
        }
        return (sample, total)
    }

    private static func formatPackedVersion(_ v: UInt32) -> String {
        let major = (v >> 16) & 0xFFFF
        let minor = (v >> 8) & 0xFF
        let patch = v & 0xFF
        return "\(major).\(minor).\(patch)"
    }
}

// MARK: IPA Workspace Manager

@MainActor
final class IPAWorkspaceManager: ObservableObject {
    @Published private(set) var apps: [InstalledIPAApp] = []
    @Published private(set) var isImporting = false

    private let logStore: StageLogStore
    private let fm = FileManager.default
    private let rootURL: URL
    private let indexURL: URL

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

    func dataDirectoryURL(for app: InstalledIPAApp) -> URL {
        workspaceURL(for: app).appendingPathComponent("Data", isDirectory: true)
    }

    func iconImage(for app: InstalledIPAApp) -> UIImage? {
        guard let rel = app.iconRelPath else { return nil }
        let url = workspaceURL(for: app).appendingPathComponent(rel)
        return UIImage(contentsOfFile: url.path)
    }

    func listWorkspaceEntries(for app: InstalledIPAApp) -> [String] {
        let base = workspaceURL(for: app)
        guard let enumerator = fm.enumerator(at: base, includingPropertiesForKeys: [.fileSizeKey], options: [.skipsHiddenFiles]) else {
            return []
        }
        var items: [String] = []
        for case let fileURL as URL in enumerator {
            let rel = fileURL.path.replacingOccurrences(of: base.path + "/", with: "")
            items.append(rel)
            if items.count >= 200 { break }
        }
        return items.sorted()
    }

    func importIPA(from url: URL) async throws -> InstalledIPAApp {
        isImporting = true
        defer { isImporting = false }

        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }

        let id = UUID()
        let wsDirName = id.uuidString
        let wsDir = rootURL.appendingPathComponent(wsDirName, isDirectory: true)
        let bundleDir = wsDir.appendingPathComponent("Bundle", isDirectory: true)
        let dataDir = wsDir.appendingPathComponent("Data", isDirectory: true)

        try fm.createDirectory(at: bundleDir, withIntermediateDirectories: true)
        for sub in ["Documents", "Library/Caches", "Library/Preferences", "tmp"] {
            try fm.createDirectory(at: dataDir.appendingPathComponent(sub, isDirectory: true), withIntermediateDirectories: true)
        }

        do {
            try await Task.detached(priority: .userInitiated) {
                try FileManager.default.unzipItem(at: url, to: bundleDir)
            }.value
        } catch {
            try? fm.removeItem(at: wsDir)
            throw AetherError.ipaExtractionFailed(error.localizedDescription)
        }

        let payloadDir = bundleDir.appendingPathComponent("Payload", isDirectory: true)
        let payloadContents = (try? fm.contentsOfDirectory(at: payloadDir, includingPropertiesForKeys: nil)) ?? []
        guard let appBundle = payloadContents.first(where: { $0.pathExtension.lowercased() == "app" }) else {
            try? fm.removeItem(at: wsDir)
            throw AetherError.ipaExtractionFailed("Không tìm thấy Payload/*.app trong IPA.")
        }

        let infoURL = appBundle.appendingPathComponent("Info.plist")
        guard let plistData = try? Data(contentsOf: infoURL),
              let plist = try? PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any] else {
            try? fm.removeItem(at: wsDir)
            throw AetherError.ipaExtractionFailed("Không thể đọc Info.plist.")
        }

        let bundleID = (plist["CFBundleIdentifier"] as? String) ?? "unknown.bundle"
        let displayName = (plist["CFBundleDisplayName"] as? String) ?? (plist["CFBundleName"] as? String) ?? appBundle.deletingPathExtension().lastPathComponent
        let version = (plist["CFBundleShortVersionString"] as? String) ?? "1.0"
        let executable = (plist["CFBundleExecutable"] as? String) ?? appBundle.deletingPathExtension().lastPathComponent
        let binaryURL = appBundle.appendingPathComponent(executable)

        let report: MachOInspectionReport
        do {
            report = try await Task.detached(priority: .userInitiated) {
                try MachO64Inspector.inspect(binaryURL: binaryURL)
            }.value
        } catch {
            try? fm.removeItem(at: wsDir)
            throw error
        }

        let iconRel = extractBestIcon(in: appBundle, plist: plist, workspaceDir: wsDir)
        let sizeBytes = computeDirectorySize(wsDir)
        let relAppPath = appBundle.path.replacingOccurrences(of: wsDir.path + "/", with: "")

        let installed = InstalledIPAApp(
            id: id,
            bundleID: bundleID,
            displayName: displayName,
            version: version,
            executableName: executable,
            workspaceDirName: wsDirName,
            appBundleRelPath: relAppPath,
            iconRelPath: iconRel,
            totalSizeBytes: sizeBytes,
            installedAt: Date(),
            machOReport: report
        )
        apps.insert(installed, at: 0)
        persistIndex()
        logStore.log(.macho, .info, "Đã nhập IPA \(displayName) (\(bundleID)) | \(report.extractedArch) | \(report.linkedDylibs.count) dylibs | \(report.totalObjcClassCount) classes")
        return installed
    }

    func resetAppData(for app: InstalledIPAApp) {
        let dataDir = dataDirectoryURL(for: app)
        try? fm.removeItem(at: dataDir)
        for sub in ["Documents", "Library/Caches", "Library/Preferences", "tmp"] {
            try? fm.createDirectory(at: dataDir.appendingPathComponent(sub, isDirectory: true), withIntermediateDirectories: true)
        }
        logStore.log(.macho, .info, "Đã xóa dữ liệu /Data của \(app.displayName).")
    }

    func deleteApp(_ app: InstalledIPAApp) {
        try? fm.removeItem(at: workspaceURL(for: app))
        apps.removeAll { $0.id == app.id }
        persistIndex()
        logStore.log(.macho, .warn, "Đã gỡ gói workspace \(app.displayName).")
    }

    private func extractBestIcon(in appBundle: URL, plist: [String: Any], workspaceDir: URL) -> String? {
        var candidates: [String] = []
        if let icons = plist["CFBundleIcons"] as? [String: Any],
           let primary = icons["CFBundlePrimaryIcon"] as? [String: Any],
           let files = primary["CFBundleIconFiles"] as? [String] {
            candidates.append(contentsOf: files.reversed())
        }
        let allFiles = (try? fm.contentsOfDirectory(at: appBundle, includingPropertiesForKeys: nil)) ?? []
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

    private func computeDirectorySize(_ url: URL) -> Int64 {
        guard let enumerator = fm.enumerator(at: url, includingPropertiesForKeys: [.fileSizeKey]) else { return 0 }
        var total: Int64 = 0
        for case let fileURL as URL in enumerator {
            if let sz = try? fileURL.resourceValues(forKeys: [.fileSizeKey]).fileSize {
                total += Int64(sz)
            }
        }
        return total
    }

    private func loadIndex() {
        guard let data = try? Data(contentsOf: indexURL),
              let decoded = try? JSONDecoder().decode([InstalledIPAApp].self, from: data) else { return }
        apps = decoded
    }

    private func persistIndex() {
        if let data = try? JSONEncoder().encode(apps) {
            try? data.write(to: indexURL, options: .atomic)
        }
    }
}

// =============================================================================
// MARK: - MODULE 3: FLOATING LIQUID GLASS WINDOWS & METAL MULTI-CAM PIP
// =============================================================================

@MainActor
final class WindowStageManager: ObservableObject {
    static let maxConcurrentWindows = 4

    @Published var sessions: [WindowSessionState] = []
    @Published var activeSessionID: UUID?
    @Published var canvasSize: CGSize = CGSize(width: 390, height: 780)
    @Published private(set) var revision: Int = 0

    private let logStore: StageLogStore
    private let geometryURL: URL
    private var savedGeometries: [String: SavedWindowGeometry] = [:]

    private let layoutTopInset: CGFloat = 108
    private let layoutBottomInset: CGFloat = 94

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

    private func bumpRevision() {
        revision &+= 1
    }

    @discardableResult
    func openIPAInspector(app: InstalledIPAApp) throws -> WindowSessionState {
        if let existing = sessions.first(where: {
            if case .ipaInspector(let id) = $0.content { return id == app.id }
            return false
        }) {
            restoreAndFocus(id: existing.id)
            return existing
        }
        guard sessions.count < Self.maxConcurrentWindows else { throw AetherError.maxWindowsReached }
        return appendSession(title: app.displayName, content: .ipaInspector(appID: app.id), geomKey: "ipa:\(app.bundleID)")
    }

    @discardableResult
    func openWebStage(urlString: String, title: String) throws -> WindowSessionState {
        guard sessions.count < Self.maxConcurrentWindows else { throw AetherError.maxWindowsReached }
        let cleanTitle = title.isEmpty ? "Web Stage #\(sessions.count + 1)" : title
        return appendSession(title: cleanTitle, content: .webStage(urlString: urlString, title: cleanTitle), geomKey: "web:\(sessions.count)")
    }

    private func appendSession(title: String, content: WindowContentKind, geomKey: String) -> WindowSessionState {
        let nextZ = (sessions.map(\.zIndex).max() ?? 0) + 1
        let usableH = max(240, canvasSize.height - layoutTopInset - layoutBottomInset)
        let defaultW = min(max(250, canvasSize.width * 0.84), max(250, canvasSize.width - 20))
        let defaultH = min(max(290, usableH * 0.68), usableH)
        let offset = CGFloat(sessions.count) * 20.0
        var frame = CGRect(x: 10 + offset, y: layoutTopInset + offset, width: defaultW, height: defaultH)
        var pinned = false

        if let saved = savedGeometries[geomKey] {
            frame = clampFrame(CGRect(x: saved.x, y: saved.y, width: saved.width, height: saved.height))
            pinned = saved.isPinned
        }

        let session = WindowSessionState(
            id: UUID(),
            title: title,
            content: content,
            frame: clampFrame(frame),
            zIndex: nextZ,
            isPinned: pinned
        )
        sessions.append(session)
        activeSessionID = session.id
        bumpRevision()
        HapticFeedback.light()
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
        HapticFeedback.soft()
    }

    func updateFrame(id: UUID, frame: CGRect) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        let clamped = clampFrame(frame)
        sessions[idx].frame = clamped
        sessions[idx].lastInteractionAt = Date()
        saveGeometry(for: sessions[idx])
        bumpRevision()
    }

    func togglePin(id: UUID) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions[idx].isPinned.toggle()
        if sessions[idx].isPinned {
            sessions[idx].isFrozen = false
            let maxZ = sessions.map(\.zIndex).max() ?? 0
            sessions[idx].zIndex = maxZ + 100
            activeSessionID = id
        }
        saveGeometry(for: sessions[idx])
        bumpRevision()
        HapticFeedback.light()
    }

    func toggleMute(id: UUID) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions[idx].isMuted.toggle()
        bumpRevision()
        HapticFeedback.soft()
    }

    func toggleFreeze(id: UUID) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions[idx].isFrozen.toggle()
        bumpRevision()
        HapticFeedback.light()
        logStore.log(.stage, .info, "\(sessions[idx].isFrozen ? "Đóng băng" : "Tiếp tục") cửa sổ '\(sessions[idx].title)'")
    }

    func toggleMinimize(id: UUID) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        sessions[idx].isMinimized.toggle()
        bumpRevision()
        HapticFeedback.soft()
    }

    func toggleMaximize(id: UUID) {
        guard let idx = sessions.firstIndex(where: { $0.id == id }) else { return }
        let usableH = max(240, canvasSize.height - layoutTopInset - layoutBottomInset)
        if sessions[idx].isMaximized {
            if let old = sessions[idx].restoredFrame { sessions[idx].frame = clampFrame(old) }
            sessions[idx].isMaximized = false
        } else {
            sessions[idx].restoredFrame = sessions[idx].frame
            sessions[idx].frame = CGRect(x: 8, y: layoutTopInset, width: max(180, canvasSize.width - 16), height: usableH)
            sessions[idx].isMaximized = true
        }
        let maxZ = sessions.map(\.zIndex).max() ?? 0
        sessions[idx].zIndex = maxZ + 1
        activeSessionID = id
        bumpRevision()
        HapticFeedback.light()
    }

    func close(id: UUID) {
        if let s = sessions.first(where: { $0.id == id }) {
            logStore.log(.stage, .info, "Đóng cửa sổ '\(s.title)'")
        }
        sessions.removeAll { $0.id == id }
        if activeSessionID == id {
            activeSessionID = visibleSessions.last?.id
        }
        bumpRevision()
        HapticFeedback.soft()
    }

    func applyLayout(_ preset: StageLayoutPreset) {
        let activeIDs = sessions.indices.filter { !sessions[$0].isMinimized }
        guard !activeIDs.isEmpty else { return }
        let w = max(200, canvasSize.width)
        let usableH = max(240, canvasSize.height - layoutTopInset - layoutBottomInset)
        let pad: CGFloat = 8

        for (order, idx) in activeIDs.enumerated() {
            sessions[idx].isMaximized = false
            switch preset {
            case .cascade:
                let cw = min(w - 28, max(220, w * 0.84))
                let ch = min(usableH - 36, max(240, usableH * 0.68))
                let step = CGFloat(order) * 22
                sessions[idx].frame = clampFrame(CGRect(x: pad + step, y: layoutTopInset + step, width: cw, height: ch))
            case .split1x2:
                let count = max(1, min(activeIDs.count, 2))
                let rowH = (usableH - pad * CGFloat(count - 1)) / CGFloat(count)
                let row = order % count
                sessions[idx].frame = CGRect(x: pad, y: layoutTopInset + CGFloat(row) * (rowH + pad), width: w - pad * 2, height: max(200, rowH))
            case .quad2x2:
                let colW = max(168, (w - pad * 3) / 2)
                let rowH = max(200, (usableH - pad) / 2)
                let col = order % 2
                let row = (order / 2) % 2
                sessions[idx].frame = CGRect(
                    x: pad + CGFloat(col) * (colW + pad),
                    y: layoutTopInset + CGFloat(row) * (rowH + pad),
                    width: colW,
                    height: rowH
                )
            case .focusStrip:
                if order == 0 {
                    sessions[idx].frame = CGRect(x: pad, y: layoutTopInset, width: w - pad * 2, height: max(220, usableH * 0.62))
                } else {
                    let stripCount = max(1, activeIDs.count - 1)
                    let itemW = max(168, (w - pad * CGFloat(stripCount + 1)) / CGFloat(stripCount))
                    let topY = layoutTopInset + usableH * 0.62 + pad
                    sessions[idx].frame = clampFrame(CGRect(
                        x: pad + CGFloat(order - 1) * (itemW + pad),
                        y: topY,
                        width: itemW,
                        height: max(190, (layoutTopInset + usableH) - topY)
                    ))
                }
            }
            saveGeometry(for: sessions[idx])
        }
        bumpRevision()
        HapticFeedback.light()
        logStore.log(.stage, .info, "Áp dụng bố cục \(preset.rawValue)")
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
        }), let idx = sessions.firstIndex(where: { $0.id == victim.id }) else {
            return nil
        }
        sessions[idx].isFrozen = true
        sessions[idx].effectiveFPS = 0
        bumpRevision()
        return sessions[idx].title
    }

    func clampFrame(_ f: CGRect) -> CGRect {
        let maxW = max(168, canvasSize.width - 12)
        let maxH = max(200, canvasSize.height - 108)
        let w = min(max(168, f.width), maxW)
        let h = min(max(200, f.height), maxH)
        let x = min(max(6, f.origin.x), max(6, canvasSize.width - w - 6))
        let minY: CGFloat = 54
        let maxY: CGFloat = max(minY, canvasSize.height - layoutBottomInset - 54)
        let y = min(max(minY, f.origin.y), maxY)
        return CGRect(x: x, y: y, width: w, height: h)
    }

    private func geometryKey(for s: WindowSessionState) -> String {
        switch s.content {
        case .ipaInspector(let id): return "ipa:\(id.uuidString)"
        case .webStage(_, let title): return "web:\(title)"
        }
    }

    private func saveGeometry(for s: WindowSessionState) {
        let key = geometryKey(for: s)
        savedGeometries[key] = SavedWindowGeometry(
            key: key, x: s.frame.origin.x, y: s.frame.origin.y,
            width: s.frame.width, height: s.frame.height, isPinned: s.isPinned
        )
        if let data = try? JSONEncoder().encode(Array(savedGeometries.values)) {
            try? data.write(to: geometryURL, options: .atomic)
        }
    }

    private func loadGeometries() {
        guard let data = try? Data(contentsOf: geometryURL),
              let items = try? JSONDecoder().decode([SavedWindowGeometry].self, from: data) else { return }
        for item in items { savedGeometries[item.key] = item }
    }
}

// MARK: Isolated Web & IPA Inspector Content Controllers

final class IsolatedWebStageController: UIViewController, WKNavigationDelegate, UITextFieldDelegate {
    private let initialURLString: String
    private var webView: WKWebView!
    private let addressField = UITextField()
    private let progressView = UIProgressView(progressViewStyle: .bar)
    private var progressObservation: NSKeyValueObservation?
    private var isFrozen = false

    init(urlString: String) {
        self.initialURLString = urlString
        super.init(nibName: nil, bundle: nil)
    }
    required init?(coder: NSCoder) { fatalError() }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .clear

        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.allowsInlineMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = []

        webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = self
        webView.isOpaque = false
        webView.backgroundColor = UIColor.black.withAlphaComponent(0.25)
        webView.translatesAutoresizingMaskIntoConstraints = false

        let bar = UIStackView()
        bar.axis = .horizontal
        bar.spacing = 6
        bar.alignment = .center
        bar.layoutMargins = UIEdgeInsets(top: 5, left: 8, bottom: 5, right: 8)
        bar.isLayoutMarginsRelativeArrangement = true
        bar.backgroundColor = UIColor.white.withAlphaComponent(0.05)
        bar.translatesAutoresizingMaskIntoConstraints = false

        let backBtn = makeBarButton(symbol: "chevron.left", action: #selector(goBack))
        let reloadBtn = makeBarButton(symbol: "arrow.clockwise", action: #selector(reloadPage))

        addressField.text = initialURLString
        addressField.font = .systemFont(ofSize: 11, weight: .medium)
        addressField.textColor = .white
        addressField.backgroundColor = UIColor.white.withAlphaComponent(0.11)
        addressField.layer.cornerRadius = 11
        addressField.layer.cornerCurve = .continuous
        addressField.leftView = UIView(frame: CGRect(x: 0, y: 0, width: 9, height: 1))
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
        progressView.tintColor = .systemCyan
        progressView.trackTintColor = .clear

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
        loadURL(initialURLString)
    }

    func setMuted(_ muted: Bool) {
        let js = "document.querySelectorAll('video,audio').forEach(e=>{e.muted=\(muted ? "true" : "false");});"
        webView?.evaluateJavaScript(js, completionHandler: nil)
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
        btn.setImage(UIImage(systemName: symbol, withConfiguration: UIImage.SymbolConfiguration(pointSize: 11, weight: .semibold)), for: .normal)
        btn.tintColor = .white.withAlphaComponent(0.9)
        btn.backgroundColor = UIColor.white.withAlphaComponent(0.10)
        btn.layer.cornerRadius = 12
        btn.widthAnchor.constraint(equalToConstant: 24).isActive = true
        btn.heightAnchor.constraint(equalToConstant: 24).isActive = true
        btn.addTarget(self, action: action, for: .touchUpInside)
        return btn
    }

    private func loadURL(_ text: String) {
        var raw = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if !raw.contains("://") { raw = "https://" + raw }
        if let url = URL(string: raw) {
            webView.load(URLRequest(url: url))
        }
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

struct IPAInspectorWindowView: View {
    let app: InstalledIPAApp
    let workspaceFiles: [String]
    let onResetData: () -> Void
    @State private var tab = 0

    var body: some View {
        VStack(spacing: 0) {
            Picker("", selection: $tab) {
                Text("Mach-O").tag(0)
                Text("Dylibs (\(app.machOReport.linkedDylibs.count))").tag(1)
                Text("Classes (\(app.machOReport.totalObjcClassCount))").tag(2)
                Text("Files").tag(3)
            }
            .pickerStyle(.segmented)
            .padding(8)

            ScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    if tab == 0 {
                        VStack(alignment: .leading, spacing: 5) {
                            infoRow("Bundle ID", app.bundleID)
                            infoRow("Executable", "\(app.executableName) (\(app.machOReport.extractedArch))")
                            infoRow("File Type", "\(app.machOReport.fileTypeName)\(app.machOReport.isFatUniversal ? " [Fat]" : "")")
                            infoRow("UUID", app.machOReport.uuidString)
                            infoRow("MinOS / SDK", "\(app.machOReport.minOS) / \(app.machOReport.sdkVersion)")
                            infoRow("Encrypted", app.machOReport.isEncrypted ? "YES (FairPlay)" : "NO")
                            infoRow("CodeSig", app.machOReport.hasCodeSignature ? "Present" : "Unsigned")
                            infoRow("Binary Size", ByteCountFormatter.string(fromByteCount: Int64(app.machOReport.binarySizeBytes), countStyle: .file))
                        }
                        .padding(10)
                        .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

                        Text("Segments (\(app.machOReport.segments.count))")
                            .font(.caption.bold()).foregroundStyle(.cyan)
                            .padding(.top, 4)
                        VStack(spacing: 4) {
                            ForEach(app.machOReport.segments) { seg in
                                HStack {
                                    Text(seg.name).font(.system(size: 10, weight: .semibold, design: .monospaced))
                                    Spacer()
                                    Text("\(seg.sectionCount) sects • \(ByteCountFormatter.string(fromByteCount: Int64(seg.fileSize), countStyle: .memory))")
                                        .font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary)
                                }
                                .padding(.horizontal, 10).padding(.vertical, 6)
                                .background(Color.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            }
                        }
                    } else if tab == 1 {
                        ForEach(app.machOReport.linkedDylibs, id: \.self) { lib in
                            Text(lib)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.9))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 8).padding(.vertical, 5)
                                .background(Color.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                        }
                        if !app.machOReport.rpaths.isEmpty {
                            Text("RPaths").font(.caption.bold()).foregroundStyle(.orange).padding(.top, 4)
                            ForEach(app.machOReport.rpaths, id: \.self) { rp in
                                Text(rp).font(.system(size: 10, design: .monospaced)).foregroundStyle(.orange)
                            }
                        }
                    } else if tab == 2 {
                        Text("Hiển thị \(app.machOReport.objcClassSample.count)/\(app.machOReport.totalObjcClassCount) Obj-C classes")
                            .font(.caption2).foregroundStyle(.secondary)
                        ForEach(app.machOReport.objcClassSample, id: \.self) { cls in
                            Text(cls).font(.system(size: 10, design: .monospaced)).foregroundStyle(.mint)
                        }
                    } else {
                        Button("Reset /Data Sandbox", role: .destructive, action: onResetData)
                            .buttonStyle(.bordered).controlSize(.small)
                        ForEach(workspaceFiles, id: \.self) { f in
                            Text(f).font(.system(size: 10, design: .monospaced)).foregroundStyle(.white.opacity(0.82))
                        }
                    }
                }
                .padding(.horizontal, 10)
                .padding(.bottom, 12)
            }
        }
        .background(Color.clear)
    }

    private func infoRow(_ k: String, _ v: String) -> some View {
        HStack(alignment: .top) {
            Text(k).font(.system(size: 10, weight: .semibold)).foregroundStyle(.secondary).frame(width: 78, alignment: .leading)
            Text(v).font(.system(size: 10, design: .monospaced)).foregroundStyle(.white).textSelection(.enabled)
            Spacer(minLength: 0)
        }
    }
}

// MARK: Floating Liquid Glass Window Container (Concentric 24pt + Elevation Shadow)

final class FloatingWindowContainerView: UIView {
    let sessionID: UUID

    private let glassShell = UIVisualEffectView(effect: UIBlurEffect(style: .systemUltraThinMaterialDark))
    private let topSheenLine = UIView()
    private let titleBar = UIView()
    private let titleDivider = UIView()
    private let titleLabel = UILabel()
    private let statusBadge = UILabel()
    private let pinBtn = UIButton(type: .system)
    private let muteBtn = UIButton(type: .system)
    private let freezeBtn = UIButton(type: .system)
    private let minBtn = UIButton(type: .system)
    private let closeBtn = UIButton(type: .system)
    private let contentHost = UIView()
    private let freezeOverlay = UIVisualEffectView(effect: UIBlurEffect(style: .systemUltraThinMaterialDark))
    private let resizeHandle = UIView()

    private var dragOrigin = CGPoint.zero
    private var resizeStartSize = CGSize.zero
    private let cornerRadius: CGFloat = 24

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

    override func layoutSubviews() {
        super.layoutSubviews()
        layer.shadowPath = UIBezierPath(roundedRect: bounds, cornerRadius: cornerRadius).cgPath
    }

    private func setupUI() {
        backgroundColor = .clear
        clipsToBounds = false
        layer.shadowColor = UIColor.black.cgColor
        layer.shadowOpacity = 0.55
        layer.shadowRadius = 22
        layer.shadowOffset = CGSize(width: 0, height: 12)

        glassShell.translatesAutoresizingMaskIntoConstraints = false
        glassShell.layer.cornerRadius = cornerRadius
        glassShell.layer.cornerCurve = .continuous
        glassShell.layer.borderWidth = 1.0
        glassShell.layer.borderColor = UIColor.white.withAlphaComponent(0.28).cgColor
        glassShell.clipsToBounds = true
        addSubview(glassShell)

        let root = glassShell.contentView

        topSheenLine.translatesAutoresizingMaskIntoConstraints = false
        topSheenLine.backgroundColor = UIColor.white.withAlphaComponent(0.24)
        root.addSubview(topSheenLine)

        titleBar.translatesAutoresizingMaskIntoConstraints = false
        titleBar.backgroundColor = UIColor.white.withAlphaComponent(0.06)
        root.addSubview(titleBar)

        titleDivider.translatesAutoresizingMaskIntoConstraints = false
        titleDivider.backgroundColor = UIColor.white.withAlphaComponent(0.12)
        root.addSubview(titleDivider)

        titleLabel.font = .systemFont(ofSize: 13, weight: .semibold)
        titleLabel.textColor = .white
        titleLabel.lineBreakMode = .byTruncatingTail

        statusBadge.font = .monospacedSystemFont(ofSize: 9, weight: .bold)
        statusBadge.textColor = .systemCyan
        statusBadge.backgroundColor = UIColor.systemCyan.withAlphaComponent(0.18)
        statusBadge.layer.cornerRadius = 8
        statusBadge.layer.cornerCurve = .continuous
        statusBadge.clipsToBounds = true
        statusBadge.textAlignment = .center
        statusBadge.widthAnchor.constraint(greaterThanOrEqualToConstant: 42).isActive = true
        statusBadge.heightAnchor.constraint(equalToConstant: 18).isActive = true

        configureGlassCircleButton(pinBtn, symbol: "pin", tint: .white.withAlphaComponent(0.75), action: #selector(tapPin))
        configureGlassCircleButton(muteBtn, symbol: "speaker.wave.2", tint: .white.withAlphaComponent(0.75), action: #selector(tapMute))
        configureGlassCircleButton(freezeBtn, symbol: "snowflake", tint: .white.withAlphaComponent(0.75), action: #selector(tapFreeze))
        configureGlassCircleButton(minBtn, symbol: "minus", tint: .systemYellow, action: #selector(tapMin))
        configureGlassCircleButton(closeBtn, symbol: "xmark", tint: .systemRed, action: #selector(tapClose))

        let stack = UIStackView(arrangedSubviews: [titleLabel, statusBadge, pinBtn, muteBtn, freezeBtn, minBtn, closeBtn])
        stack.axis = .horizontal
        stack.spacing = 5
        stack.alignment = .center
        stack.translatesAutoresizingMaskIntoConstraints = false
        titleBar.addSubview(stack)

        contentHost.translatesAutoresizingMaskIntoConstraints = false
        contentHost.clipsToBounds = true
        contentHost.backgroundColor = .clear
        root.addSubview(contentHost)

        freezeOverlay.translatesAutoresizingMaskIntoConstraints = false
        freezeOverlay.isHidden = true
        let frozenPill = UILabel()
        frozenPill.text = "  FROZEN • RAM SAVED  "
        frozenPill.font = .monospacedSystemFont(ofSize: 11, weight: .bold)
        frozenPill.textColor = .white
        frozenPill.backgroundColor = UIColor.systemCyan.withAlphaComponent(0.28)
        frozenPill.layer.cornerRadius = 14
        frozenPill.layer.cornerCurve = .continuous
        frozenPill.clipsToBounds = true
        frozenPill.translatesAutoresizingMaskIntoConstraints = false
        frozenPill.heightAnchor.constraint(equalToConstant: 28).isActive = true
        freezeOverlay.contentView.addSubview(frozenPill)
        root.addSubview(freezeOverlay)

        resizeHandle.translatesAutoresizingMaskIntoConstraints = false
        resizeHandle.backgroundColor = UIColor.white.withAlphaComponent(0.16)
        resizeHandle.layer.cornerRadius = 13
        resizeHandle.layer.borderWidth = 0.7
        resizeHandle.layer.borderColor = UIColor.white.withAlphaComponent(0.32).cgColor
        let gripIcon = UIImageView(image: UIImage(systemName: "arrow.up.left.and.arrow.down.right", withConfiguration: UIImage.SymbolConfiguration(pointSize: 10, weight: .bold)))
        gripIcon.tintColor = .white.withAlphaComponent(0.85)
        gripIcon.translatesAutoresizingMaskIntoConstraints = false
        resizeHandle.addSubview(gripIcon)
        root.addSubview(resizeHandle)

        NSLayoutConstraint.activate([
            glassShell.topAnchor.constraint(equalTo: topAnchor),
            glassShell.leadingAnchor.constraint(equalTo: leadingAnchor),
            glassShell.trailingAnchor.constraint(equalTo: trailingAnchor),
            glassShell.bottomAnchor.constraint(equalTo: bottomAnchor),

            topSheenLine.topAnchor.constraint(equalTo: root.topAnchor),
            topSheenLine.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 20),
            topSheenLine.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -20),
            topSheenLine.heightAnchor.constraint(equalToConstant: 1),

            titleBar.topAnchor.constraint(equalTo: root.topAnchor),
            titleBar.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            titleBar.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            titleBar.heightAnchor.constraint(equalToConstant: 42),

            titleDivider.topAnchor.constraint(equalTo: titleBar.bottomAnchor),
            titleDivider.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            titleDivider.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            titleDivider.heightAnchor.constraint(equalToConstant: 0.5),

            stack.leadingAnchor.constraint(equalTo: titleBar.leadingAnchor, constant: 12),
            stack.trailingAnchor.constraint(equalTo: titleBar.trailingAnchor, constant: -10),
            stack.centerYAnchor.constraint(equalTo: titleBar.centerYAnchor),

            contentHost.topAnchor.constraint(equalTo: titleDivider.bottomAnchor),
            contentHost.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            contentHost.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            contentHost.bottomAnchor.constraint(equalTo: root.bottomAnchor),

            freezeOverlay.topAnchor.constraint(equalTo: contentHost.topAnchor),
            freezeOverlay.leadingAnchor.constraint(equalTo: contentHost.leadingAnchor),
            freezeOverlay.trailingAnchor.constraint(equalTo: contentHost.trailingAnchor),
            freezeOverlay.bottomAnchor.constraint(equalTo: contentHost.bottomAnchor),
            frozenPill.centerXAnchor.constraint(equalTo: freezeOverlay.contentView.centerXAnchor),
            frozenPill.centerYAnchor.constraint(equalTo: freezeOverlay.contentView.centerYAnchor),

            resizeHandle.widthAnchor.constraint(equalToConstant: 26),
            resizeHandle.heightAnchor.constraint(equalToConstant: 26),
            resizeHandle.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -6),
            resizeHandle.bottomAnchor.constraint(equalTo: root.bottomAnchor, constant: -6),
            gripIcon.centerXAnchor.constraint(equalTo: resizeHandle.centerXAnchor),
            gripIcon.centerYAnchor.constraint(equalTo: resizeHandle.centerYAnchor)
        ])

        let pan = UIPanGestureRecognizer(target: self, action: #selector(handleTitlePan(_:)))
        titleBar.addGestureRecognizer(pan)
        let dblTap = UITapGestureRecognizer(target: self, action: #selector(handleDoubleTap))
        dblTap.numberOfTapsRequired = 2
        titleBar.addGestureRecognizer(dblTap)
        let resizePan = UIPanGestureRecognizer(target: self, action: #selector(handleResizePan(_:)))
        resizeHandle.addGestureRecognizer(resizePan)
    }

    func attachContentView(_ childView: UIView) {
        contentHost.subviews.forEach { $0.removeFromSuperview() }
        childView.backgroundColor = .clear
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
            statusBadge.backgroundColor = UIColor.systemRed.withAlphaComponent(0.20)
            glassShell.layer.borderColor = UIColor.systemRed.withAlphaComponent(0.65).cgColor
        } else if state.effectiveFPS <= 5 {
            statusBadge.text = " \(state.effectiveFPS)FPS "
            statusBadge.textColor = .systemOrange
            statusBadge.backgroundColor = UIColor.systemOrange.withAlphaComponent(0.20)
            glassShell.layer.borderColor = UIColor.systemOrange.withAlphaComponent(0.65).cgColor
        } else {
            statusBadge.text = " \(state.effectiveFPS)FPS "
            statusBadge.textColor = .systemCyan
            statusBadge.backgroundColor = UIColor.systemCyan.withAlphaComponent(0.20)
            glassShell.layer.borderColor = isActive
                ? UIColor.systemCyan.withAlphaComponent(0.75).cgColor
                : UIColor.white.withAlphaComponent(0.26).cgColor
        }

        pinBtn.setImage(UIImage(systemName: state.isPinned ? "pin.fill" : "pin"), for: .normal)
        pinBtn.tintColor = state.isPinned ? .systemCyan : .white.withAlphaComponent(0.75)
        pinBtn.backgroundColor = state.isPinned ? UIColor.systemCyan.withAlphaComponent(0.24) : UIColor.white.withAlphaComponent(0.10)

        muteBtn.setImage(UIImage(systemName: state.isMuted ? "speaker.slash.fill" : "speaker.wave.2"), for: .normal)
        muteBtn.tintColor = state.isMuted ? .systemOrange : .white.withAlphaComponent(0.75)
        muteBtn.backgroundColor = state.isMuted ? UIColor.systemOrange.withAlphaComponent(0.24) : UIColor.white.withAlphaComponent(0.10)

        freezeBtn.tintColor = state.isFrozen ? .systemCyan : .white.withAlphaComponent(0.75)
        freezeBtn.backgroundColor = state.isFrozen ? UIColor.systemCyan.withAlphaComponent(0.24) : UIColor.white.withAlphaComponent(0.10)

        freezeOverlay.isHidden = !state.isFrozen
    }

    override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView? {
        let hit = super.hitTest(point, with: event)
        if hit != nil { onFocus?() }
        return hit
    }

    private func configureGlassCircleButton(_ btn: UIButton, symbol: String, tint: UIColor, action: Selector) {
        btn.setImage(UIImage(systemName: symbol, withConfiguration: UIImage.SymbolConfiguration(pointSize: 10.5, weight: .semibold)), for: .normal)
        btn.tintColor = tint
        btn.backgroundColor = UIColor.white.withAlphaComponent(0.10)
        btn.layer.cornerRadius = 13
        btn.widthAnchor.constraint(equalToConstant: 26).isActive = true
        btn.heightAnchor.constraint(equalToConstant: 26).isActive = true
        btn.addTarget(self, action: action, for: .touchUpInside)
    }

    @objc private func handleTitlePan(_ g: UIPanGestureRecognizer) {
        guard let parent = superview else { return }
        switch g.state {
        case .began:
            onFocus?()
            dragOrigin = frame.origin
        case .changed:
            let t = g.translation(in: parent)
            var next = CGRect(x: dragOrigin.x + t.x, y: dragOrigin.y + t.y, width: frame.width, height: frame.height)
            let snap: CGFloat = 12
            if abs(next.minX - 6) < snap { next.origin.x = 6 }
            if abs(next.minY - 108) < snap { next.origin.y = 108 }
            if abs(next.maxX - (parent.bounds.width - 6)) < snap { next.origin.x = parent.bounds.width - 6 - next.width }
            frame = clampClosure?(next) ?? next
        case .ended, .cancelled:
            onFrameChanged?(frame)
        default: break
        }
    }

    @objc private func handleResizePan(_ g: UIPanGestureRecognizer) {
        guard let parent = superview else { return }
        switch g.state {
        case .began:
            onFocus?()
            resizeStartSize = frame.size
        case .changed:
            let t = g.translation(in: parent)
            let candidate = CGRect(x: frame.origin.x, y: frame.origin.y, width: resizeStartSize.width + t.x, height: resizeStartSize.height + t.y)
            frame = clampClosure?(candidate) ?? candidate
        case .ended, .cancelled:
            onFrameChanged?(frame)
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
        view.backgroundColor = .clear
        view.isOpaque = false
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

        let ordered = stageManager.sessions.sorted { $0.zIndex < $1.zIndex }
        for session in ordered {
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

    func activeWindowViewsForPiP() -> [(view: UIView, isActive: Bool, isFrozen: Bool)] {
        let visible = stageManager.visibleSessions.prefix(4)
        return visible.compactMap { s in
            guard let v = containers[s.id] else { return nil }
            return (v, stageManager.activeSessionID == s.id, s.isFrozen)
        }
    }

    private func bindCallbacks(container: FloatingWindowContainerView, sessionID: UUID) {
        container.clampClosure = { [weak self] rect in
            self?.stageManager.clampFrame(rect) ?? rect
        }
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
        case .ipaInspector(let appID):
            if let app = workspaceManager.apps.first(where: { $0.id == appID }) {
                let files = workspaceManager.listWorkspaceEntries(for: app)
                let root = IPAInspectorWindowView(app: app, workspaceFiles: files) { [weak workspaceManager] in
                    workspaceManager?.resetAppData(for: app)
                }
                let hosting = UIHostingController(rootView: root)
                hosting.view.backgroundColor = .clear
                return hosting
            }
            let fallback = UIHostingController(rootView: Text("Workspace không tồn tại").foregroundStyle(.secondary))
            fallback.view.backgroundColor = .clear
            return fallback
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

// MARK: Metal Multi-Cam PiP Engine (Runtime-Compiled MSL 2.4 + Zero-Copy CVPixelBufferPool)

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
    @Published private(set) var isPiPPossible = false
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
    private var outputSize = CGSize(width: 720, height: 406)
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
        if (gid.x >= outTex.get_width() || gid.y >= outTex.get_height()) {
            return;
        }

        if (u.blackoutMode == 1) {
            uint corner = u.heartbeatPhase & 3;
            uint px = (corner == 1 || corner == 3) ? (u.outputWidth - 3) : 1;
            uint py = (corner >= 2) ? (u.outputHeight - 3) : 1;
            bool isDot = (gid.x >= px && gid.x < px + 2 && gid.y >= py && gid.y < py + 2);
            half4 col = isDot ? half4(0.02h, 0.14h, 0.18h, 1.0h) : half4(0.0h, 0.0h, 0.0h, 1.0h);
            outTex.write(col, gid);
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
        bool onBorder = (lx < bw || ly < bw || lx + bw >= cellW || ly + bw >= cellH);

        if (onBorder) {
            bool isActive = (int(slot) == u.activeSlotIndex && slot < u.activeCount);
            half4 borderCol = isActive ? half4(0.0h, 0.85h, 1.0h, 1.0h) : half4(0.14h, 0.16h, 0.22h, 1.0h);
            outTex.write(borderCol, gid);
            return;
        }

        if (slot >= u.activeCount) {
            outTex.write(half4(0.03h, 0.04h, 0.06h, 1.0h), gid);
            return;
        }

        float cellAspect = float(cellW) / float(cellH);
        float texAspect = float(tex0.get_width()) / float(max(1u, tex0.get_height()));
        float2 uv = float2(float(lx) / float(cellW), float(ly) / float(cellH));

        if (texAspect > cellAspect) {
            float scaleY = texAspect / cellAspect;
            uv.y = (uv.y - 0.5f) * scaleY + 0.5f;
        } else {
            float scaleX = cellAspect / texAspect;
            uv.x = (uv.x - 0.5f) * scaleX + 0.5f;
        }

        if (uv.x < 0.0f || uv.x > 1.0f || uv.y < 0.0f || uv.y > 1.0f) {
            outTex.write(half4(0.03h, 0.04h, 0.06h, 1.0h), gid);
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
        guard let device else {
            logStore.log(.pip, .error, "Không tìm thấy GPU Metal.")
            return
        }
        do {
            let library = try device.makeLibrary(source: Self.mslSource, options: nil)
            guard let fn = library.makeFunction(name: "composeMultiWindowGrid") else { return }
            pipelineState = try device.makeComputePipelineState(function: fn)
        } catch {
            logStore.log(.pip, .error, "Biên dịch shader Metal lỗi: \(error.localizedDescription)")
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

        guard AVPictureInPictureController.isPictureInPictureSupported() else {
            logStore.log(.pip, .warn, "Thiết bị không hỗ trợ PiP.")
            return
        }
        let source = AVPictureInPictureController.ContentSource(
            sampleBufferDisplayLayer: hostView.displayLayer,
            playbackDelegate: self
        )
        let controller = AVPictureInPictureController(contentSource: source)
        controller.delegate = self
        controller.canStartPictureInPictureAutomaticallyFromInline = true
        pipController = controller
        isPiPPossible = controller.isPictureInPicturePossible
    }

    func rebuildOutputPool() {
        let baseW = 960.0 * resolutionScale
        let baseH = 540.0 * resolutionScale
        let w = max(240, Int(baseW) & ~1)
        let h = max(136, Int(baseH) & ~1)
        outputSize = CGSize(width: w, height: h)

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
        if let cache = textureCache {
            CVMetalTextureCacheFlush(cache, 0)
        }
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
        guard let pipelineState, let commandQueue, let textureCache, let pool = pixelBufferPool,
              slotTextures.count == 4 else { return }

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

        var outPixelBuffer: CVPixelBuffer?
        let poolStatus = CVPixelBufferPoolCreatePixelBuffer(kCFAllocatorDefault, pool, &outPixelBuffer)
        guard poolStatus == kCVReturnSuccess, let pixelBuffer = outPixelBuffer else { return }

        let w = CVPixelBufferGetWidth(pixelBuffer)
        let h = CVPixelBufferGetHeight(pixelBuffer)
        var cvTex: CVMetalTexture?
        let texStatus = CVMetalTextureCacheCreateTextureFromImage(
            kCFAllocatorDefault, textureCache, pixelBuffer, nil, .bgra8Unorm, w, h, 0, &cvTex
        )
        guard texStatus == kCVReturnSuccess, let cvTex, let outMTLTex = CVMetalTextureGetTexture(cvTex) else { return }

        heartbeatPhase &+= 1
        var uniforms = GridCompositorUniforms(
            layoutMode: layoutMode.rawValue,
            activeCount: UInt32(windows.count),
            outputWidth: UInt32(w),
            outputHeight: UInt32(h),
            borderWidth: 2,
            activeSlotIndex: activeSlot,
            frozenMask: frozenMask,
            blackoutMode: blackoutMode ? 1 : 0,
            heartbeatPhase: heartbeatPhase
        )

        guard let cmdBuf = commandQueue.makeCommandBuffer(),
              let encoder = cmdBuf.makeComputeCommandEncoder() else { return }
        encoder.setComputePipelineState(pipelineState)
        for i in 0..<4 { encoder.setTexture(slotTextures[i], index: i) }
        encoder.setTexture(outMTLTex, index: 4)
        encoder.setBytes(&uniforms, length: MemoryLayout<GridCompositorUniforms>.stride, index: 0)

        let tgSize = MTLSize(width: 16, height: 16, depth: 1)
        let gridSize = MTLSize(width: (w + 15) / 16, height: (h + 15) / 16, depth: 1)
        encoder.dispatchThreadgroups(gridSize, threadsPerThreadgroup: tgSize)
        encoder.endEncoding()
        cmdBuf.commit()
        cmdBuf.waitUntilCompleted()

        enqueueSampleBuffer(pixelBuffer)
    }

    private func captureViewIntoSlot(_ targetView: UIView, slotIndex: Int) {
        guard slotIndex < slotScratchBuffers.count, targetView.bounds.width > 1, targetView.bounds.height > 1 else { return }
        let w = slotWidth
        let h = slotHeight
        let bpr = w * 4
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        let bitmapInfo = CGBitmapInfo.byteOrder32Little.rawValue | CGImageAlphaInfo.premultipliedFirst.rawValue

        autoreleasepool {
            slotScratchBuffers[slotIndex].withUnsafeMutableBytes { raw in
                guard let base = raw.baseAddress,
                      let ctx = CGContext(data: base, width: w, height: h, bitsPerComponent: 8, bytesPerRow: bpr, space: colorSpace, bitmapInfo: bitmapInfo) else { return }
                ctx.setFillColor(UIColor(red: 0.04, green: 0.05, blue: 0.08, alpha: 1).cgColor)
                ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
                ctx.translateBy(x: 0, y: CGFloat(h))
                ctx.scaleBy(x: CGFloat(w) / targetView.bounds.width, y: -CGFloat(h) / targetView.bounds.height)
                targetView.layer.render(in: ctx)
            }
        }
        slotScratchBuffers[slotIndex].withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            slotTextures[slotIndex].replace(
                region: MTLRegionMake2D(0, 0, w, h),
                mipmapLevel: 0,
                withBytes: base,
                bytesPerRow: bpr
            )
        }
    }

    private func enqueueSampleBuffer(_ pixelBuffer: CVPixelBuffer) {
        let renderer = hostView.displayLayer.sampleBufferRenderer
        if renderer.status == .failed {
            renderer.flush()
        }
        var formatDesc: CMVideoFormatDescription?
        CMVideoFormatDescriptionCreateForImageBuffer(allocator: kCFAllocatorDefault, imageBuffer: pixelBuffer, formatDescriptionOut: &formatDesc)
        guard let formatDesc else { return }

        var timing = CMSampleTimingInfo(
            duration: CMTime(value: 1, timescale: CMTimeScale(max(1, targetFPS))),
            presentationTimeStamp: CMClockGetTime(CMClockGetHostTimeClock()),
            decodeTimeStamp: .invalid
        )
        var sampleBuffer: CMSampleBuffer?
        let status = CMSampleBufferCreateReadyWithImageBuffer(
            allocator: kCFAllocatorDefault,
            imageBuffer: pixelBuffer,
            formatDescription: formatDesc,
            sampleTiming: &timing,
            sampleBufferOut: &sampleBuffer
        )
        if status == noErr, let sampleBuffer, renderer.isReadyForMoreMediaData {
            renderer.enqueue(sampleBuffer)
        }
    }
}

extension MetalPiPEngine: AVPictureInPictureControllerDelegate, AVPictureInPictureSampleBufferPlaybackDelegate {
    nonisolated func pictureInPictureControllerDidStartPictureInPicture(_ pictureInPictureController: AVPictureInPictureController) {
        Task { @MainActor [weak self] in
            self?.isPiPActive = true
            self?.logStore.log(.pip, .info, "PiP Multi-Cam đã kích hoạt.")
        }
    }

    nonisolated func pictureInPictureControllerDidStopPictureInPicture(_ pictureInPictureController: AVPictureInPictureController) {
        Task { @MainActor [weak self] in
            self?.isPiPActive = false
            self?.logStore.log(.pip, .info, "PiP Multi-Cam đã dừng.")
        }
    }

    nonisolated func pictureInPictureController(_ pictureInPictureController: AVPictureInPictureController, failedToStartPictureInPictureWithError error: Error) {
        Task { @MainActor [weak self] in
            self?.isPiPActive = false
            self?.logStore.log(.pip, .error, "PiP lỗi khởi chạy: \(error.localizedDescription)")
        }
    }

    nonisolated func pictureInPictureController(_ pictureInPictureController: AVPictureInPictureController, setPlaying playing: Bool) {}

    nonisolated func pictureInPictureControllerTimeRangeForPlayback(_ pictureInPictureController: AVPictureInPictureController) -> CMTimeRange {
        CMTimeRange(start: .zero, duration: .positiveInfinity)
    }

    nonisolated func pictureInPictureControllerIsPlaybackPaused(_ pictureInPictureController: AVPictureInPictureController) -> Bool {
        false
    }

    nonisolated func pictureInPictureController(_ pictureInPictureController: AVPictureInPictureController, didTransitionToRenderSize newRenderSize: CMVideoDimensions) {}

    nonisolated func pictureInPictureController(_ pictureInPictureController: AVPictureInPictureController, skipByInterval skipInterval: CMTime, completion completionHandler: @escaping () -> Void) {
        completionHandler()
    }
}

// =============================================================================
// MARK: - MODULE 4: AFK GOVERNOR 3 LỚP, JETSAM ANTI-OOM & iOS 26 LIQUID GLASS UI
// =============================================================================

final class WeakDisplayLinkProxy: NSObject {
    private let tickHandler: @MainActor () -> Void
    init(tickHandler: @escaping @MainActor () -> Void) { self.tickHandler = tickHandler }
    @objc func handleTick() {
        Task { @MainActor in tickHandler() }
    }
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

    init(
        telemetry: SystemTelemetryManager,
        stageManager: WindowStageManager,
        pipEngine: MetalPiPEngine,
        canvasController: StageCanvasViewController,
        logStore: StageLogStore
    ) {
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
        HapticFeedback.light()
        if isAFKActive {
            afkElapsedSeconds = 0
            if profile.keepAliveAudioEnabled { startSilentAudio() }
            startAFKTimer()
            logStore.log(.afk, .info, "Kích hoạt AFK Governor (Target \(profile.backgroundTargetFPS) FPS)")
        } else {
            stopAFKTimer()
            stopSilentAudio()
            profile.blackoutOLEDEnabled = false
            logStore.log(.afk, .info, "Đã tắt AFK Governor.")
        }
        applyProfile()
    }

    func handleScenePhase(_ phase: ScenePhase) {
        switch phase {
        case .background:
            isInBackground = true
            if isAFKActive && profile.keepAliveAudioEnabled && !isAudioRunning {
                startSilentAudio()
            }
            telemetry.startPolling(intervalSeconds: 3.0)
            updateDisplayLinkRate()
            logStore.log(.afk, .info, "App xuống nền — chuyển nhịp tiết kiệm.")
        case .active:
            isInBackground = false
            telemetry.startPolling(intervalSeconds: 1.0)
            updateDisplayLinkRate()
        case .inactive:
            break
        @unknown default:
            break
        }
    }

    func applyProfile() {
        pipEngine.layoutMode = profile.pipLayoutMode
        pipEngine.blackoutMode = profile.blackoutOLEDEnabled
        if abs(pipEngine.resolutionScale - profile.pipResolutionScale) > 0.01 {
            pipEngine.resolutionScale = profile.pipResolutionScale
        }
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
            let throttled = min(5, currentDesiredFPS())
            stageManager.updateAllEffectiveFPS(throttled)
            setDisplayLinkFPS(throttled)
        case .red:
            if pipEngine.resolutionScale > 0.5 { pipEngine.resolutionScale = 0.5 }
            pipEngine.flushTextureCache()
            URLCache.shared.removeAllCachedResponses()
            setDisplayLinkFPS(2)
            stageManager.updateAllEffectiveFPS(2)
            if profile.autoFreezeOnRedRAM, let frozenTitle = stageManager.freezeLowestPriorityWindow() {
                oomSavesCount += 1
                logStore.log(.afk, .warn, "Anti-OOM (Đỏ): Đã tự động đóng băng '\(frozenTitle)' để giữ sống phiên ghim.")
            }
        }
    }

    private func currentDesiredFPS() -> Int {
        if telemetry.snapshot.thermal == .critical { return 2 }
        if telemetry.snapshot.thermal == .serious { return min(5, profile.backgroundTargetFPS) }
        if isAFKActive || isInBackground || profile.blackoutOLEDEnabled {
            return max(1, min(5, profile.backgroundTargetFPS))
        }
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

    private func updateDisplayLinkRate() {
        setDisplayLinkFPS(currentDesiredFPS())
    }

    private func setDisplayLinkFPS(_ fps: Int) {
        let clamped = Float(max(1, min(30, fps)))
        displayLink?.preferredFrameRateRange = CAFrameRateRange(minimum: clamped, maximum: clamped, preferred: clamped)
    }

    private func prepareSilentAudioEngine() {
        guard let format = AVAudioFormat(standardFormatWithSampleRate: 44100, channels: 1),
              let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: 44100) else { return }
        buffer.frameLength = 44100
        if let ch = buffer.floatChannelData?[0] {
            ch.initialize(repeating: 0.0, count: 44100)
        }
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
            if !audioEngine.isRunning {
                try audioEngine.start()
            }
            if !playerNode.isPlaying {
                playerNode.scheduleBuffer(silentBuffer, at: nil, options: .loops)
                playerNode.play()
            }
            isAudioRunning = true
            logStore.log(.afk, .info, "Silent PCM Keep-Alive đang chạy (44.1kHz).")
        } catch {
            isAudioRunning = false
            logStore.log(.afk, .error, "Không thể bật Audio Keep-Alive: \(error.localizedDescription)")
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

    private func stopAFKTimer() {
        afkTimerTask?.cancel()
        afkTimerTask = nil
    }

    private func registerNotifications() {
        let nc = NotificationCenter.default
        observers.append(nc.addObserver(forName: UIApplication.didReceiveMemoryWarningNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.logStore.log(.afk, .error, "Nhận cảnh báo didReceiveMemoryWarning từ iOS!")
                self?.evaluateMemoryAndThermalGuard(forceRed: true)
            }
        })
        observers.append(nc.addObserver(forName: AVAudioSession.interruptionNotification, object: nil, queue: .main) { [weak self] note in
            let typeVal = note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt
            Task { @MainActor in
                guard let self, self.isAFKActive, self.profile.keepAliveAudioEnabled else { return }
                if typeVal == AVAudioSession.InterruptionType.ended.rawValue {
                    self.startSilentAudio()
                    self.logStore.log(.afk, .info, "Khôi phục Audio Keep-Alive sau ngắt quãng.")
                }
            }
        })
        observers.append(nc.addObserver(forName: AVAudioSession.routeChangeNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                guard let self, self.isAFKActive, self.profile.keepAliveAudioEnabled else { return }
                if !self.audioEngine.isRunning { self.startSilentAudio() }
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

// MARK: SwiftUI iOS 26 Liquid Glass Main Stage

enum ActiveDockSheet: Identifiable {
    case vault, pairing, pip, afk, console
    var id: Int { hashValue }
}

struct MainStageView: View {
    @ObservedObject var logStore: StageLogStore
    @ObservedObject var telemetry: SystemTelemetryManager
    @ObservedObject var workspace: IPAWorkspaceManager
    @ObservedObject var stageManager: WindowStageManager
    @ObservedObject var pipEngine: MetalPiPEngine
    @ObservedObject var afkGovernor: AFKGovernor
    let canvasController: StageCanvasViewController

    @State private var activeSheet: ActiveDockSheet?
    @State private var alertMessage: String?

    var body: some View {
        ZStack {
            LiquidGlassAmbientCanvas()

            StageCanvasRepresentable(controller: canvasController, revision: stageManager.revision)
                .ignoresSafeArea(edges: .bottom)
                .overlay {
                    if stageManager.visibleSessions.isEmpty {
                        emptyStageGlassCard
                    }
                }
                .overlay(alignment: .top) {
                    VStack(spacing: 8) {
                        floatingTelemetryHUD
                        floatingLayoutAndMinimizedStrip
                    }
                    .padding(.top, 6)
                }
                .overlay(alignment: .bottom) {
                    floatingGlassDock
                        .padding(.bottom, 8)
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
                .transition(.opacity)
            }
        }
        .preferredColorScheme(.dark)
        .sheet(item: $activeSheet) { sheet in
            Group {
                switch sheet {
                case .vault:
                    IPAVaultSheet(workspace: workspace, stageManager: stageManager) { err in alertMessage = err }
                case .pairing:
                    PairingAndTunnelSheet(telemetry: telemetry) { err in alertMessage = err }
                case .pip:
                    PiPControlSheet(pipEngine: pipEngine, afkGovernor: afkGovernor, canvasController: canvasController)
                case .afk:
                    AFKControlSheet(afkGovernor: afkGovernor, telemetry: telemetry)
                case .console:
                    ConsoleLogSheet(logStore: logStore)
                }
            }
            .presentationCornerRadius(32)
            .presentationBackground(.ultraThinMaterial)
            .presentationDragIndicator(.visible)
        }
        .alert("AetherStage", isPresented: Binding(get: { alertMessage != nil }, set: { if !$0 { alertMessage = nil } })) {
            Button("Đóng", role: .cancel) {}
        } message: {
            Text(alertMessage ?? "")
        }
    }

    private var floatingTelemetryHUD: some View {
        HStack(spacing: 8) {
            HStack(spacing: 5) {
                Circle()
                    .fill(telemetry.snapshot.pressureTier.color)
                    .frame(width: 8, height: 8)
                    .shadow(color: telemetry.snapshot.pressureTier.color.opacity(0.8), radius: 4)
                Text(String(format: "%.0f/%.0fMB", telemetry.snapshot.memory.footprintMB, telemetry.snapshot.memory.availableMB))
                    .font(.system(size: 11, weight: .semibold, design: .rounded))
                    .monospacedDigit()
            }

            Capsule().fill(Color.white.opacity(0.18)).frame(width: 1, height: 14)

            Label(telemetry.snapshot.thermal.rawValue, systemImage: "thermometer.medium")
                .font(.system(size: 10, weight: .semibold, design: .rounded))
                .foregroundStyle(telemetry.snapshot.thermal.color)

            Capsule().fill(Color.white.opacity(0.18)).frame(width: 1, height: 14)

            HStack(spacing: 3) {
                Circle().fill(telemetry.snapshot.tunnelState.color).frame(width: 6, height: 6)
                Text(telemetry.snapshot.tunnelState.badgeText)
                    .font(.system(size: 10, weight: .bold, design: .rounded))
                    .foregroundStyle(telemetry.snapshot.tunnelState.color)
            }

            Spacer(minLength: 4)

            if afkGovernor.isAFKActive {
                Text(formatDuration(afkGovernor.afkElapsedSeconds))
                    .font(.system(size: 10, weight: .bold, design: .rounded))
                    .monospacedDigit()
                    .foregroundStyle(.cyan)
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(Color.cyan.opacity(0.20), in: Capsule())
            }

            Text("\(stageManager.sessions.count)/4")
                .font(.system(size: 11, weight: .bold, design: .rounded))
                .monospacedDigit()
                .foregroundStyle(.white)
                .padding(.horizontal, 8).padding(.vertical, 3)
                .background(Color.white.opacity(0.14), in: Capsule())
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .liquidGlass(in: Capsule(), tint: telemetry.snapshot.pressureTier.color, elevation: 14)
        .padding(.horizontal, 12)
    }

    private var floatingLayoutAndMinimizedStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(StageLayoutPreset.allCases) { preset in
                    Button {
                        stageManager.applyLayout(preset)
                    } label: {
                        Text(preset.rawValue)
                            .font(.system(size: 11, weight: .semibold, design: .rounded))
                            .foregroundStyle(.white.opacity(0.9))
                            .padding(.horizontal, 11).padding(.vertical, 6)
                            .liquidGlass(in: Capsule(), tint: .white, material: .ultraThinMaterial, elevation: 6)
                    }
                    .buttonStyle(GlassPressButtonStyle())
                }

                if !stageManager.minimizedSessions.isEmpty {
                    ForEach(stageManager.minimizedSessions) { s in
                        Button {
                            stageManager.restoreAndFocus(id: s.id)
                        } label: {
                            Label(s.title, systemImage: "macwindow")
                                .font(.system(size: 11, weight: .semibold, design: .rounded))
                                .foregroundStyle(.cyan)
                                .padding(.horizontal, 11).padding(.vertical, 6)
                                .liquidGlass(in: Capsule(), tint: .cyan, material: .thinMaterial, elevation: 8)
                        }
                        .buttonStyle(GlassPressButtonStyle())
                    }
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 2)
        }
    }

    private var emptyStageGlassCard: some View {
        VStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(Color.cyan.opacity(0.16))
                    .frame(width: 68, height: 68)
                    .overlay(Circle().strokeBorder(Color.cyan.opacity(0.45), lineWidth: 1))
                Image(systemName: "macwindow.on.rectangle")
                    .font(.system(size: 28, weight: .semibold))
                    .foregroundStyle(.cyan)
            }
            Text("AetherStage")
                .font(.system(size: 22, weight: .bold, design: .rounded))
            Text("Chạy tối đa 4 cửa sổ kính nổi song song, ghép lưới Metal PiP và treo AFK siêu lâu.")
                .font(.system(size: 13, weight: .regular, design: .rounded))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 8)

            HStack(spacing: 10) {
                Button {
                    HapticFeedback.light()
                    activeSheet = .vault
                } label: {
                    Label("Kho IPA / Web", systemImage: "plus.app.fill")
                        .font(.system(size: 13, weight: .semibold, design: .rounded))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 16).padding(.vertical, 10)
                        .background(Color.cyan.opacity(0.32), in: Capsule())
                        .overlay(Capsule().strokeBorder(Color.cyan.opacity(0.65), lineWidth: 1))
                }
                .buttonStyle(GlassPressButtonStyle())

                Button {
                    HapticFeedback.light()
                    activeSheet = .pairing
                } label: {
                    Label("Pairing", systemImage: "key.fill")
                        .font(.system(size: 13, weight: .semibold, design: .rounded))
                        .foregroundStyle(.white.opacity(0.92))
                        .padding(.horizontal, 16).padding(.vertical, 10)
                        .background(Color.white.opacity(0.12), in: Capsule())
                        .overlay(Capsule().strokeBorder(Color.white.opacity(0.28), lineWidth: 0.9))
                }
                .buttonStyle(GlassPressButtonStyle())
            }
            .padding(.top, 4)
        }
        .padding(.vertical, 26)
        .padding(.horizontal, 24)
        .frame(maxWidth: 320)
        .liquidGlass(in: RoundedRectangle(cornerRadius: 30, style: .continuous), tint: .cyan, elevation: 22)
    }

    private var floatingGlassDock: some View {
        HStack(spacing: 4) {
            dockItem(title: "Vault", icon: "shippingbox.fill", active: !stageManager.sessions.isEmpty) { activeSheet = .vault }
            dockItem(title: "Pairing", icon: "key.fill", active: telemetry.activeProfile != nil) { activeSheet = .pairing }
            dockItem(title: "PiP", icon: "pip.enter", active: pipEngine.isPiPActive) { activeSheet = .pip }
            dockItem(title: "AFK", icon: "moon.stars.fill", active: afkGovernor.isAFKActive) { activeSheet = .afk }
            dockItem(title: "Logs", icon: "terminal.fill", active: false) { activeSheet = .console }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .liquidGlass(in: Capsule(), tint: .cyan, material: .ultraThinMaterial, elevation: 20)
        .padding(.horizontal, 16)
    }

    private func dockItem(title: String, icon: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button {
            HapticFeedback.soft()
            action()
        } label: {
            VStack(spacing: 3) {
                Image(systemName: icon)
                    .font(.system(size: 17, weight: .semibold))
                Text(title)
                    .font(.system(size: 10, weight: .semibold, design: .rounded))
            }
            .foregroundStyle(active ? .cyan : .white.opacity(0.82))
            .frame(maxWidth: .infinity)
            .padding(.vertical, 6)
            .background {
                if active {
                    Capsule()
                        .fill(Color.cyan.opacity(0.18))
                        .overlay(Capsule().strokeBorder(Color.cyan.opacity(0.38), lineWidth: 0.8))
                }
            }
        }
        .buttonStyle(GlassPressButtonStyle())
    }

    private func formatDuration(_ sec: Int) -> String {
        String(format: "%02d:%02d:%02d", sec / 3600, (sec % 3600) / 60, sec % 60)
    }
}

// MARK: Liquid Glass Dock Sheets

struct IPAVaultSheet: View {
    @ObservedObject var workspace: IPAWorkspaceManager
    @ObservedObject var stageManager: WindowStageManager
    let onError: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var showImporter = false
    @State private var webURLInput = "https://github.com"
    @State private var webTitleInput = ""

    private var ipaContentTypes: [UTType] {
        var types: [UTType] = [.archive, .data]
        if let ipa = UTType(filenameExtension: "ipa") { types.insert(ipa, at: 0) }
        return types
    }

    var body: some View {
        NavigationStack {
            List {
                Section("Mở cửa sổ Web Stage độc lập (Isolated Cookie/Session)") {
                    TextField("URL (VD: https://...)", text: $webURLInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    TextField("Tên cửa sổ (tùy chọn)", text: $webTitleInput)
                    Button("Mở Web Stage mới") {
                        do {
                            try stageManager.openWebStage(urlString: webURLInput, title: webTitleInput)
                            dismiss()
                        } catch { onError(error.localizedDescription) }
                    }
                    .fontWeight(.semibold)
                    .foregroundStyle(.cyan)
                }
                .listRowBackground(Color.white.opacity(0.07))

                Section("Gói .IPA đã giải nén & phân tích Mach-O (\(workspace.apps.count))") {
                    if workspace.isImporting {
                        HStack { ProgressView(); Text("Đang giải nén & quét Mach-O...") }
                    }
                    if workspace.apps.isEmpty {
                        Text("Chưa có file .ipa nào. Bấm nút + góc trên để nhập.").foregroundStyle(.secondary)
                    } else {
                        ForEach(workspace.apps) { app in
                            HStack(spacing: 10) {
                                if let img = workspace.iconImage(for: app) {
                                    Image(uiImage: img)
                                        .resizable()
                                        .frame(width: 40, height: 40)
                                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                                } else {
                                    Image(systemName: "app.dashed")
                                        .font(.title2)
                                        .frame(width: 40, height: 40)
                                        .foregroundStyle(.cyan)
                                        .background(Color.cyan.opacity(0.14), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                }
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(app.displayName).font(.headline)
                                    Text("\(app.bundleID) • \(app.machOReport.extractedArch) • \(app.machOReport.linkedDylibs.count) dylibs")
                                        .font(.caption2).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button("Mở") {
                                    do {
                                        try stageManager.openIPAInspector(app: app)
                                        dismiss()
                                    } catch { onError(error.localizedDescription) }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.cyan)
                                .buttonBorderShape(.capsule)
                                .controlSize(.small)
                            }
                            .swipeActions(edge: .trailing) {
                                Button("Xóa", role: .destructive) { workspace.deleteApp(app) }
                                Button("Reset Data") { workspace.resetAppData(for: app) }.tint(.orange)
                            }
                        }
                    }
                }
                .listRowBackground(Color.white.opacity(0.07))
            }
            .scrollContentBackground(.hidden)
            .navigationTitle("IPA Vault")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) { Button("Đóng") { dismiss() } }
                ToolbarItem(placement: .topBarTrailing) {
                    Button { showImporter = true } label: { Image(systemName: "plus.circle.fill").font(.title3) }
                }
            }
            .fileImporter(isPresented: $showImporter, allowedContentTypes: ipaContentTypes) { result in
                if case .success(let url) = result {
                    Task {
                        do { _ = try await workspace.importIPA(from: url) }
                        catch { onError(error.localizedDescription) }
                    }
                }
            }
        }
    }
}

struct PairingAndTunnelSheet: View {
    @ObservedObject var telemetry: SystemTelemetryManager
    let onError: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var showImporter = false
    @State private var hostText = ""
    @State private var portText = ""
    @State private var useTLS = false

    private var pairingTypes: [UTType] {
        var types: [UTType] = [.propertyList, .xml, .data]
        if let p = UTType(filenameExtension: "mobiledevicepairing") { types.insert(p, at: 0) }
        return types
    }

    var body: some View {
        NavigationStack {
            Form {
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
                                .buttonBorderShape(.capsule)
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
                        .foregroundStyle(.cyan)
                        Spacer()
                        Text(telemetry.snapshot.tunnelState.badgeText)
                            .font(.system(.caption, design: .rounded).bold())
                            .foregroundStyle(telemetry.snapshot.tunnelState.color)
                    }
                }
                .listRowBackground(Color.white.opacity(0.07))

                Section("Hồ sơ Pairing trong Keychain (\(telemetry.pairingProfiles.count))") {
                    Button { showImporter = true } label: {
                        Label("Nhập tệp .mobiledevicepairing", systemImage: "doc.badge.plus")
                            .foregroundStyle(.cyan)
                    }
                    ForEach(telemetry.pairingProfiles) { p in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(p.label).font(.headline)
                                Spacer()
                                if telemetry.activeProfileID == p.id {
                                    Text("ACTIVE")
                                        .font(.caption2.bold())
                                        .padding(.horizontal, 7).padding(.vertical, 2)
                                        .background(Color.cyan.opacity(0.22), in: Capsule())
                                        .foregroundStyle(.cyan)
                                }
                            }
                            Text("UDID: \(p.udid)").font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary)
                            Text("HostCert: \(p.hostCertSubject) | \(p.privateKeyFormat)").font(.caption2).foregroundStyle(.mint)
                            Text("SHA256: \(p.hostCertSHA256.prefix(35))...").font(.system(size: 9, design: .monospaced)).foregroundStyle(.secondary)
                        }
                        .contentShape(Rectangle())
                        .onTapGesture { telemetry.activeProfileID = p.id }
                        .swipeActions {
                            Button("Xóa", role: .destructive) { telemetry.deletePairingProfile(p) }
                        }
                    }
                }
                .listRowBackground(Color.white.opacity(0.07))
            }
            .scrollContentBackground(.hidden)
            .navigationTitle("Pairing & Tunnel")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Xong") { dismiss() } } }
            .onAppear {
                hostText = telemetry.tunnelConfig.host
                portText = "\(telemetry.tunnelConfig.port)"
                useTLS = telemetry.tunnelConfig.useTLS
            }
            .fileImporter(isPresented: $showImporter, allowedContentTypes: pairingTypes) { res in
                if case .success(let url) = res {
                    do { try telemetry.importPairingFile(url: url) }
                    catch { onError(error.localizedDescription) }
                }
            }
        }
    }
}

struct PiPControlSheet: View {
    @ObservedObject var pipEngine: MetalPiPEngine
    @ObservedObject var afkGovernor: AFKGovernor
    let canvasController: StageCanvasViewController
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("Metal Multi-Cam Picture-in-Picture") {
                    Button {
                        HapticFeedback.light()
                        pipEngine.togglePiP(from: canvasController)
                    } label: {
                        Label(
                            pipEngine.isPiPActive ? "Dừng cửa sổ nổi PiP" : "Khởi chạy cửa sổ nổi PiP",
                            systemImage: pipEngine.isPiPActive ? "pip.exit" : "pip.enter"
                        )
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                    .tint(pipEngine.isPiPActive ? .red : .cyan)

                    Picker("Lưới ghép cửa sổ", selection: $afkGovernor.profile.pipLayoutMode) {
                        ForEach(PiPLayoutMode.allCases) { m in Text(m.label).tag(m) }
                    }
                    .pickerStyle(.segmented)

                    Picker("Độ phân giải PiP", selection: $afkGovernor.profile.pipResolutionScale) {
                        Text("0.5x (480p)").tag(0.5)
                        Text("0.75x (720p)").tag(0.75)
                        Text("1.0x (960p)").tag(1.0)
                    }
                    .pickerStyle(.segmented)

                    Stepper("FPS khi mở app: \(afkGovernor.profile.pipTargetFPS) FPS", value: $afkGovernor.profile.pipTargetFPS, in: 1...30)
                }
                .listRowBackground(Color.white.opacity(0.07))
            }
            .scrollContentBackground(.hidden)
            .navigationTitle("PiP Multi-Cam")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Xong") { dismiss() } } }
        }
    }
}

struct AFKControlSheet: View {
    @ObservedObject var afkGovernor: AFKGovernor
    @ObservedObject var telemetry: SystemTelemetryManager
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("AFK Governor 3 Lớp") {
                    Button {
                        afkGovernor.toggleAFK()
                    } label: {
                        Label(
                            afkGovernor.isAFKActive ? "Tắt chế độ Treo AFK" : "Bật chế độ Treo AFK Siêu Lâu",
                            systemImage: afkGovernor.isAFKActive ? "stop.circle.fill" : "moon.stars.fill"
                        )
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                    .tint(afkGovernor.isAFKActive ? .red : .cyan)

                    Toggle("Silent PCM Audio Keep-Alive", isOn: $afkGovernor.profile.keepAliveAudioEnabled)
                    Stepper("Khóa FPS chạy nền: \(afkGovernor.profile.backgroundTargetFPS) FPS", value: $afkGovernor.profile.backgroundTargetFPS, in: 1...5)
                    Toggle("Auto-Freeze cửa sổ khi RAM Đỏ", isOn: $afkGovernor.profile.autoFreezeOnRedRAM)

                    Button {
                        if !afkGovernor.isAFKActive { afkGovernor.toggleAFK() }
                        afkGovernor.profile.blackoutOLEDEnabled = true
                        dismiss()
                    } label: {
                        Label("Kích hoạt Blackout OLED ngay", systemImage: "iphone.slash")
                            .foregroundStyle(.orange)
                    }
                }
                .listRowBackground(Color.white.opacity(0.07))

                Section("Chỉ số Jetsam & Hệ thống") {
                    LabeledContent("RAM Khả dụng", value: String(format: "%.1f MB", telemetry.snapshot.memory.availableMB))
                    LabeledContent("Phys Footprint", value: String(format: "%.1f MB", telemetry.snapshot.memory.footprintMB))
                    LabeledContent("Ngưỡng áp lực", value: telemetry.snapshot.pressureTier.rawValue)
                    LabeledContent("Audio Engine", value: afkGovernor.isAudioRunning ? "Đang chạy" : "Dừng")
                    LabeledContent("Số lần cứu OOM", value: "\(afkGovernor.oomSavesCount)")
                }
                .listRowBackground(Color.white.opacity(0.07))
            }
            .scrollContentBackground(.hidden)
            .navigationTitle("AFK & Anti-OOM")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Xong") { dismiss() } } }
        }
    }
}

struct ConsoleLogSheet: View {
    @ObservedObject var logStore: StageLogStore
    @Environment(\.dismiss) private var dismiss
    @State private var selectedSub: StageLogSubsystem?
    @State private var searchText = ""

    private var filtered: [StageLogEntry] {
        logStore.entries.reversed().filter { entry in
            let matchSub = selectedSub == nil || entry.subsystem == selectedSub
            let matchTxt = searchText.isEmpty || entry.message.localizedCaseInsensitiveContains(searchText)
            return matchSub && matchTxt
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        filterChip(label: "ALL", isSelected: selectedSub == nil) { selectedSub = nil }
                        ForEach(StageLogSubsystem.allCases, id: \.self) { sub in
                            filterChip(label: sub.rawValue, isSelected: selectedSub == sub) { selectedSub = sub }
                        }
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                }
                List(filtered) { e in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text("[\(e.subsystem.rawValue)]")
                                .font(.system(size: 10, weight: .bold, design: .monospaced))
                                .foregroundStyle(e.severity.color)
                            Spacer()
                            Text(e.timestamp, style: .time)
                                .font(.system(size: 9, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                        Text(e.message)
                            .font(.system(size: 11, design: .monospaced))
                    }
                    .listRowBackground(Color.white.opacity(0.05))
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
            }
            .searchable(text: $searchText, prompt: "Lọc log...")
            .navigationTitle("Console (\(logStore.entries.count))")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Copy") { UIPasteboard.general.string = logStore.exportPlainText() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    HStack {
                        Button("Clear", role: .destructive) { logStore.clear() }
                        Button("Xong") { dismiss() }
                    }
                }
            }
        }
    }

    private func filterChip(label: String, isSelected: Bool, action: @escaping () -> Void) -> some View {
        Button(label, action: action)
            .font(.system(size: 11, weight: .semibold, design: .rounded))
            .padding(.horizontal, 10).padding(.vertical, 5)
            .background(isSelected ? Color.cyan.opacity(0.28) : Color.white.opacity(0.10), in: Capsule())
            .overlay(Capsule().strokeBorder(isSelected ? Color.cyan.opacity(0.6) : Color.white.opacity(0.18), lineWidth: 0.8))
    }
}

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
                    .font(.system(size: 11, weight: .medium, design: .rounded))
                    .monospacedDigit()
                ZStack {
                    Circle().stroke(Color.white.opacity(0.14), lineWidth: 3).frame(width: 48, height: 48)
                    Circle().trim(from: 0, to: holdProgress).stroke(Color.cyan, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        .rotationEffect(.degrees(-90)).frame(width: 48, height: 48)
                    Text("2s").font(.system(size: 11, weight: .semibold, design: .rounded))
                }
                .padding(.top, 8)
                Text("Nhấn giữ 2 giây để mở khóa")
                    .font(.system(size: 11, design: .rounded))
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
                        HapticFeedback.light()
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
            MainStageView(
                logStore: container.logStore,
                telemetry: container.telemetry,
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
    let workspace: IPAWorkspaceManager
    let stageManager: WindowStageManager
    let canvasController: StageCanvasViewController
    let pipEngine: MetalPiPEngine
    let afkGovernor: AFKGovernor

    init() {
        let logs = StageLogStore()
        let tel = SystemTelemetryManager(logStore: logs)
        let ws = IPAWorkspaceManager(logStore: logs)
        let stage = WindowStageManager(logStore: logs)
        let canvas = StageCanvasViewController(stageManager: stage, workspaceManager: ws)
        let pip = MetalPiPEngine(logStore: logs)
        let afk = AFKGovernor(telemetry: tel, stageManager: stage, pipEngine: pip, canvasController: canvas, logStore: logs)

        self.logStore = logs
        self.telemetry = tel
        self.workspace = ws
        self.stageManager = stage
        self.canvasController = canvas
        self.pipEngine = pip
        self.afkGovernor = afk
        logs.log(.system, .info, "AetherStage Liquid Glass đã khởi tạo hoàn tất.")
    }
}
