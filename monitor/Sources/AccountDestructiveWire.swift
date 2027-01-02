import Foundation

enum DestructiveAccountAction: String, CaseIterable {
    case unbindArchive = "unbind_archive"
    case unbindAndPurgeLive = "unbind_and_purge_live"
    case clearUnassignedLive = "clear_unassigned_live"
    case resetCLI = "reset_cli"
    case overwriteArchive = "overwrite_archive"
    case cleanupEnvironment = "cleanup_environment"

    var cleanupScope: String {
        switch self {
        case .unbindArchive: return "archive_only"
        case .unbindAndPurgeLive: return "archive_and_verified_live"
        case .clearUnassignedLive: return "unassigned_live_only"
        case .resetCLI: return "cli_auth_only"
        case .overwriteArchive: return "archive_overwrite"
        case .cleanupEnvironment: return "slot_environment_only"
        }
    }
}

/// Rust-minted `DestructiveAccountConfirmation`, captured when the confirmation UI opens and sent verbatim
/// on stdin so the engine rejects the request if the slot, archive, revision or live login changed meanwhile.
struct DestructiveConfirmationSnapshot: Codable, Equatable {
    var operationId: String?
    var agentId: String?
    var expectedSlotId: String?
    var expectedArchiveId: String?
    var expectedArchiveRevision: UInt64?
    var expectedIndexRevision: UInt64?
    var expectedLiveIdentity: String?
    var expectedEnvironmentRevision: UInt64? = nil
    var action: String?
    var cleanupScope: String?
}

enum AccountDestructiveRequestBuilder {
    static func prepareArgs(_ product: String, slot: String?, action: DestructiveAccountAction) -> [String] {
        var args = ["account", "prepare-confirm"]
        if let slot, !slot.isEmpty { args.append(slot) }
        args += ["--product", product, "--action", action.rawValue, "--scope", action.cleanupScope]
        return args
    }

    static func decode(_ data: Data) throws -> DestructiveConfirmationSnapshot {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let snapshot = try decoder.decode(DestructiveConfirmationSnapshot.self, from: data)
        guard snapshot.operationId?.isEmpty == false else {
            throw NSError(domain: "Switcher", code: 5, userInfo: [NSLocalizedDescriptionKey: "后台未返回有效的破坏性操作确认。"])
        }
        return snapshot
    }

    static func encode(_ snapshot: DestructiveConfirmationSnapshot) throws -> Data {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        return try encoder.encode(snapshot)
    }

    static func key(_ product: String, slot: String?, action: DestructiveAccountAction) -> String {
        "\(product)|\(slot ?? "")|\(action.rawValue)"
    }
}

