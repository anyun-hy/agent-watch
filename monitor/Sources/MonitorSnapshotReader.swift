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

    private struct ProducerIdentity {
        let pid: UInt32
        let uid: UInt32
        let startSeconds: UInt64
        let startMicroseconds: UInt32
        let executable: String

        init?(raw: [String: Any]) {
            guard let pid = SnapshotRunner.uint32Value(raw["pid"]),
                  let uid = SnapshotRunner.uint32Value(raw["uid"]),
                  let startSeconds = SnapshotRunner.uint64Value(raw["start_seconds"]),
                  let startMicroseconds = SnapshotRunner.uint32Value(raw["start_microseconds"]),
                  let executable = raw["executable"] as? String,
                  pid > 1,
                  pid <= UInt32(Int32.max),
                  startSeconds > 0,
                  startMicroseconds < 1_000_000,
                  executable.hasPrefix("/"),
                  executable.utf8.count <= 16_384,
                  !executable.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
                return nil
            }
            self.pid = pid
            self.uid = uid
            self.startSeconds = startSeconds
            self.startMicroseconds = startMicroseconds
            self.executable = executable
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

    static func tryReadDirectSnapshot(now: Double = Date().timeIntervalSince1970) -> MonitorSnapshot? {
        guard now.isFinite else { return nil }
        let watchRoot = resolveWatchRoot()
        let snapshotURL = watchRoot.appendingPathComponent("state/runtime-snapshot.json")
        guard let bytes = readRegularFileBounded(at: snapshotURL, maxBytes: maxSnapshotBytes),
              let top = (try? JSONSerialization.jsonObject(with: bytes)) as? [String: Any],
              intValue(top["schema"]) == 1,
              let producerRaw = top["producer"] as? [String: Any],
              let producer = ProducerIdentity(raw: producerRaw),
              producer.uid == getuid(),
              producer.matchesRunningProcess,
              var snapshotObj = top["snapshot"] as? [String: Any],
              let capturedAt = doubleValue(snapshotObj["capturedAt"]),
              capturedAt.isFinite else {
            return nil
        }

        let elapsed = now - capturedAt
        guard (-2.0...30.0).contains(elapsed) else {
            return nil
        }

        // In external VPN mode, defer to watch-engine if managed-vpn mode needs live projection
        // that differs from the snapshot's proxy entrySource; in managed mode, runtime-snapshot
        // already carries managed_proxy_snapshot, and we only bail out if managed-vpn-runtime.json
        // was updated more recently than snapshot.proxy.observedAt.
        let managedRuntimeURL = watchRoot.appendingPathComponent("state/managed-vpn-runtime.json")
        if let runtimeBytes = readRegularFileBounded(at: managedRuntimeURL, maxBytes: 256 * 1024),
           let runtimeObj = (try? JSONSerialization.jsonObject(with: runtimeBytes)) as? [String: Any],
           (runtimeObj["mode"] as? String) == "managed",
           let runtimeUpdatedAt = doubleValue(runtimeObj["updated_at"]) {
            let proxyObj = snapshotObj["proxy"] as? [String: Any]
            let snapEntrySource = proxyObj?["entrySource"] as? String
            let snapObservedAt = doubleValue(proxyObj?["observedAt"]) ?? 0
            if snapEntrySource != "managed-vpn" || runtimeUpdatedAt > snapObservedAt {
                return nil
            }
        }

        let heartbeatAge = max(0.0, elapsed)
        if var healthObj = snapshotObj["health"] as? [String: Any] {
            healthObj["heartbeatAge"] = heartbeatAge
            snapshotObj["health"] = healthObj
        } else {
            return nil
        }

        mergeLiveChannelSupervision(
            watchRoot: watchRoot,
            producer: producer,
            now: now,
            snapshotObj: &snapshotObj
        )
        snapshotObj.removeValue(forKey: "channelEvents")

        guard JSONSerialization.isValidJSONObject(snapshotObj),
              let normalized = try? JSONSerialization.data(withJSONObject: snapshotObj) else {
            return nil
        }
        return try? JSONDecoder().decode(MonitorSnapshot.self, from: normalized)
    }

    private static func mergeLiveChannelSupervision(
        watchRoot: URL,
        producer: ProducerIdentity,
        now: Double,
        snapshotObj: inout [String: Any]
    ) {
        let frameURL = watchRoot.appendingPathComponent("state/channel-supervision.json")
        guard let bytes = readRegularFileBounded(at: frameURL, maxBytes: maxSnapshotBytes),
              var liveFrame = (try? JSONSerialization.jsonObject(with: bytes)) as? [String: Any],
              let liveId = liveFrame["producer_identity"] as? [String: Any],
              uint32Value(liveId["pid"]) == producer.pid,
              uint32Value(liveId["uid"]) == producer.uid,
              uint64Value(liveId["start_seconds"]) == producer.startSeconds,
              uint32Value(liveId["start_microseconds"]) == producer.startMicroseconds,
              (liveId["executable_path"] as? String) == producer.executable,
              let liveAt = doubleValue(liveFrame["captured_at"]),
              liveAt.isFinite,
              (-2.0...30.0).contains(now - liveAt) else {
            return
        }

        let snapSup = snapshotObj["channelSupervision"] as? [String: Any]
        let snapBoot = (snapSup?["producer_boot_id"] as? String) ?? ""
        let liveBoot = (liveFrame["producer_boot_id"] as? String) ?? ""
        let snapSeq = uint64Value(snapSup?["snapshot_seq"]) ?? 0
        let liveSeq = uint64Value(liveFrame["snapshot_seq"]) ?? 0
        let snapAt = doubleValue(snapSup?["captured_at"]) ?? 0.0

        let liveEgressChanged: Bool = {
            guard let liveEgress = liveFrame["live_egress"] as? [String: Any] else {
                return false
            }
            guard let snapEgress = snapSup?["live_egress"] as? [String: Any] else {
                return true
            }
            return !NSDictionary(dictionary: liveEgress).isEqual(to: snapEgress)
        }()

        let fresher = snapSup == nil
            || liveBoot != snapBoot
            || liveSeq > snapSeq
            || (liveSeq == snapSeq && (liveAt > snapAt || liveEgressChanged))
        guard fresher else { return }

        liveFrame.removeValue(forKey: "events")
        let vpnSupervision = liveFrame.removeValue(forKey: "vpn_supervision") ?? NSNull()
        snapshotObj["channelSupervision"] = liveFrame
        snapshotObj["vpnSupervision"] = vpnSupervision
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

    private static func intValue(_ any: Any?) -> Int? {
        if let n = any as? Int { return n }
        if let n = any as? NSNumber { return n.intValue }
        return nil
    }

    private static func uint32Value(_ any: Any?) -> UInt32? {
        if let n = any as? UInt32 { return n }
        if let n = any as? Int, n >= 0, n <= Int(UInt32.max) { return UInt32(n) }
        if let n = any as? NSNumber {
            let v = n.int64Value
            if v >= 0 && v <= Int64(UInt32.max) { return UInt32(v) }
        }
        return nil
    }

    private static func uint64Value(_ any: Any?) -> UInt64? {
        if let n = any as? UInt64 { return n }
        if let n = any as? Int, n >= 0 { return UInt64(n) }
        if let n = any as? NSNumber {
            let v = n.int64Value
            if v >= 0 { return UInt64(v) }
            return n.uint64Value
        }
        return nil
    }

    private static func doubleValue(_ any: Any?) -> Double? {
        if let d = any as? Double { return d }
        if let n = any as? NSNumber { return n.doubleValue }
        return nil
    }
}
