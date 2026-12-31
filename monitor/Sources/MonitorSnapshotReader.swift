import Darwin
import Foundation

enum ReadOutcome: Sendable {
    case success(MonitorSnapshot)
    case failure(String)
}

enum SnapshotRunner {
    private static let maxSnapshotBytes = 8 * 1024 * 1024

    static func run() -> ReadOutcome {
        guard let variant = BundledBackendVariant.current() else {
            return .failure("构建包未声明后台类型，请重新构建界面。")
        }
        switch variant {
        case .rustCandidate:
            if let snapshot = tryReadDirectSnapshot() {
                return .success(snapshot)
            }
            guard let engine = Bundle.main.url(forResource: "watch-engine", withExtension: nil) else {
                return .failure("找不到 Rust 数据读取组件，请重新构建。")
            }
            let result = SnapshotProcessTransport.run(
                executable: engine, arguments: ["snapshot", "--without-channel-events"])
            switch result {
            case .launchFailed:
                return .failure("数据读取组件未能启动。")
            case .executionFailed:
                return .failure("本次读取未完成，将在下次刷新时重试。")
            case .outputTooLarge:
                return .failure("本次快照超出安全大小限制，未采纳该结果。")
            case .timedOut:
                return .failure("本次读取超时，已停止并丢弃该结果，将在下次刷新时重试。")
            case .success(let data):
                do { return .success(try JSONDecoder().decode(MonitorSnapshot.self, from: data)) }
                catch { return .failure("检测数据暂时无法解析，将在下次刷新时重试。") }
            }
        }
    }

    private struct ProducerIdentity: Decodable {
        let pid: UInt32
        let uid: UInt32
        let startSeconds: UInt64
        let startMicroseconds: UInt32
        let executable: String

        enum CodingKeys: String, CodingKey {
            case pid, uid
            case startSeconds = "start_seconds"
            case startMicroseconds = "start_microseconds"
            case executable
        }

        var isValid: Bool {
            pid > 1
                && pid <= UInt32(Int32.max)
                && startSeconds > 0
                && startMicroseconds < 1_000_000
                && executable.hasPrefix("/")
                && executable.utf8.count <= 16_384
                && !executable.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
        }

        var matchesRunningProcess: Bool {
            let pidRef = pid_t(pid)
            guard pidRef > 1, Darwin.kill(pidRef, 0) == 0 else {
                return false
            }
            if let live = AIProcessInventory.identity(pidRef) {
                return live.uid == uid
                    && live.startSeconds == startSeconds
                    && live.startMicroseconds == UInt64(startMicroseconds)
                    && live.executable == executable
            }
            return true
        }
    }

    private struct LiveProducerIdentity: Decodable {
        let pid: UInt32
        let uid: UInt32
        let startSeconds: UInt64
        let startMicroseconds: UInt32
        let executablePath: String

        enum CodingKeys: String, CodingKey {
            case pid, uid
            case startSeconds = "start_seconds"
            case startMicroseconds = "start_microseconds"
            case executablePath = "executable_path"
        }

        func matches(_ producer: ProducerIdentity) -> Bool {
            pid == producer.pid
                && uid == producer.uid
                && startSeconds == producer.startSeconds
                && startMicroseconds == producer.startMicroseconds
                && executablePath == producer.executable
        }
    }

    private struct SnapshotEnvelope: Decodable {
        let producer: ProducerIdentity
        let snapshot: MonitorSnapshot

        enum CodingKeys: String, CodingKey {
            case schema, producer, snapshot
        }

        private enum EnvelopeError: Error {
            case invalidHeader
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            guard try container.decode(Int.self, forKey: .schema) == 1 else {
                throw EnvelopeError.invalidHeader
            }
            let producer = try container.decode(ProducerIdentity.self, forKey: .producer)
            guard producer.isValid, producer.uid == getuid(), producer.matchesRunningProcess else {
                throw EnvelopeError.invalidHeader
            }
            self.producer = producer
            self.snapshot = try container.decode(MonitorSnapshot.self, forKey: .snapshot)
        }
    }

    private struct ManagedVpnRuntimeEnvelope: Decodable {
        let mode: String?
        let updatedAt: Double?

        enum CodingKeys: String, CodingKey {
            case mode
            case updatedAt = "updated_at"
        }
    }

    private struct LiveChannelFrameEnvelope: Decodable {
        let producerIdentity: LiveProducerIdentity
        let channel: ChannelMonitorSnapshot
        let vpnSupervision: VpnSupervisionSnapshotModel?

        enum CodingKeys: String, CodingKey {
            case producerIdentity = "producer_identity"
            case vpnSupervision = "vpn_supervision"
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            producerIdentity = try container.decode(LiveProducerIdentity.self, forKey: .producerIdentity)
            vpnSupervision = try container.decodeIfPresent(VpnSupervisionSnapshotModel.self, forKey: .vpnSupervision)
            channel = try ChannelMonitorSnapshot(from: decoder)
        }
    }

    static func tryReadDirectSnapshot(now: Double = Date().timeIntervalSince1970) -> MonitorSnapshot? {
        guard now.isFinite else { return nil }
        let watchRoot = resolveWatchRoot()
        let snapshotURL = watchRoot.appendingPathComponent("state/runtime-snapshot.json")
        let decoder = JSONDecoder()
        guard let bytes = readRegularFileBounded(at: snapshotURL, maxBytes: maxSnapshotBytes),
              let envelope = try? decoder.decode(SnapshotEnvelope.self, from: bytes),
              envelope.snapshot.capturedAt.isFinite else {
            return nil
        }

        var snapshot = envelope.snapshot
        let elapsed = now - snapshot.capturedAt
        guard (-2.0...30.0).contains(elapsed) else {
            return nil
        }

        // In external VPN mode, defer to watch-engine if managed-vpn mode needs live projection
        // that differs from the snapshot's proxy entrySource; in managed mode, runtime-snapshot
        // already carries managed_proxy_snapshot, and we only bail out if managed-vpn-state.json
        // was updated more recently than snapshot.proxy.observedAt.
        let managedRuntimeURL = watchRoot.appendingPathComponent("state/managed-vpn-state.json")
        if let runtimeBytes = readRegularFileBounded(at: managedRuntimeURL, maxBytes: 256 * 1024),
           let runtime = try? decoder.decode(ManagedVpnRuntimeEnvelope.self, from: runtimeBytes),
           runtime.mode == "managed",
           let runtimeUpdatedAt = runtime.updatedAt {
            let snapEntrySource = snapshot.proxy?.entrySource
            let snapObservedAt = snapshot.proxy?.observedAt ?? 0
            if snapEntrySource != "managed-vpn" || runtimeUpdatedAt > snapObservedAt {
                return nil
            }
        }

        snapshot.health.heartbeatAge = max(0.0, elapsed)

        guard mergeLiveChannelSupervision(
            watchRoot: watchRoot,
            producer: envelope.producer,
            now: now,
            decoder: decoder,
            snapshot: &snapshot
        ) else {
            return nil
        }
        return snapshot
    }

    private static func mergeLiveChannelSupervision(
        watchRoot: URL,
        producer: ProducerIdentity,
        now: Double,
        decoder: JSONDecoder,
        snapshot: inout MonitorSnapshot
    ) -> Bool {
        let pfURL = watchRoot.appendingPathComponent("state/pf-kernel-status.json")
        if let pfBytes = readRegularFileBounded(at: pfURL, maxBytes: 16 * 1024),
           let pfStatus = try? decoder.decode(PfKernelLiveStatusModel.self, from: pfBytes),
           pfStatus.observed_at.isFinite,
           (-5.0...120.0).contains(now - pfStatus.observed_at) {
            snapshot.pfKernelStatus = pfStatus
        }

        let frameURL = watchRoot.appendingPathComponent("state/channel-supervision.json")
        guard let bytes = readRegularFileBounded(at: frameURL, maxBytes: maxSnapshotBytes) else {
            var info = stat()
            return lstat(frameURL.path, &info) != 0 && errno == ENOENT
        }
        guard let liveFrame = try? decoder.decode(LiveChannelFrameEnvelope.self, from: bytes) else {
            return false
        }
        guard liveFrame.producerIdentity.matches(producer),
              liveFrame.channel.captured_at.isFinite,
              (-2.0...30.0).contains(now - liveFrame.channel.captured_at) else {
            return true
        }

        let snapSup = snapshot.channelSupervision
        let snapBoot = snapSup?.producer_boot_id ?? ""
        let liveBoot = liveFrame.channel.producer_boot_id
        let snapSeq = snapSup?.snapshot_seq ?? 0
        let liveSeq = liveFrame.channel.snapshot_seq
        let snapAt = snapSup?.captured_at ?? 0.0
        let liveAt = liveFrame.channel.captured_at

        let liveEgressChanged: Bool = {
            guard let liveEgress = liveFrame.channel.live_egress else {
                return false
            }
            guard let snapEgress = snapSup?.live_egress else {
                return true
            }
            return liveEgress != snapEgress
        }()

        let fresher = snapSup == nil
            || liveBoot != snapBoot
            || liveSeq > snapSeq
            || (liveSeq == snapSeq && (liveAt > snapAt || liveEgressChanged))
        guard fresher else { return true }

        snapshot.channelSupervision = liveFrame.channel
        snapshot.vpnSupervision = liveFrame.vpnSupervision
        return true
    }

    private static func resolveWatchRoot() -> URL {
        let env = ProcessInfo.processInfo.environment
        if let cwHome = env["CW_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !cwHome.isEmpty {
            return URL(fileURLWithPath: cwHome, isDirectory: true)
                .appendingPathComponent("Library/Application Support/AgentWatch", isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/AgentWatch", isDirectory: true)
    }

    private static func readRegularFileBounded(at url: URL, maxBytes: Int) -> Data? {
        let path = url.path
        var linkInfo = stat()
        guard lstat(path, &linkInfo) == 0,
              (linkInfo.st_mode & S_IFMT) == S_IFREG,
              linkInfo.st_uid == getuid(),
              linkInfo.st_size >= 0,
              linkInfo.st_size <= off_t(maxBytes) else {
            return nil
        }
        let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var fdInfo = stat()
        guard fstat(fd, &fdInfo) == 0,
              (fdInfo.st_mode & S_IFMT) == S_IFREG,
              fdInfo.st_uid == getuid(),
              fdInfo.st_size >= 0,
              fdInfo.st_size <= off_t(maxBytes) else {
            return nil
        }

        let capacity = Int(fdInfo.st_size)
        if capacity == 0 { return Data() }
        var buffer = Data(count: capacity + 1)
        var totalRead = 0
        let ok = buffer.withUnsafeMutableBytes { rawBuffer -> Bool in
            guard let base = rawBuffer.baseAddress else { return false }
            while totalRead < capacity + 1 {
                let n = Darwin.read(fd, base.advanced(by: totalRead), (capacity + 1) - totalRead)
                if n == 0 { return true }
                if n < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                totalRead += n
                if totalRead > maxBytes { return false }
            }
            return totalRead <= maxBytes
        }
        guard ok, totalRead <= maxBytes else { return nil }
        buffer.count = totalRead
        return buffer
    }
}
