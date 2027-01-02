import Foundation

@main
struct SwiftWireFixture {
    static func main() throws {
        let action = CommandLine.arguments[1]
        let input = FileHandle.standardInput.readDataToEndOfFile()
        if action == "confirmation" || action == "confirmation-missing-revision" {
            var snapshot = try AccountDestructiveRequestBuilder.decode(input)
            if action == "confirmation-missing-revision" { snapshot.expectedIndexRevision = nil }
            FileHandle.standardOutput.write(try AccountDestructiveRequestBuilder.encode(snapshot))
            return
        }
        if action == "export" || action == "export-overwrite" || action == "export-overwrite-unconfirmed" || action == "export-missing-source" {
            var listResponse = try JSONDecoder().decode(ConversationListResponseModel.self, from: input)
            if action == "export-missing-source" {
                var fields = try JSONSerialization.jsonObject(with: input) as! [String: Any]
                fields.removeValue(forKey: "archive_id")
                listResponse = try JSONDecoder().decode(
                    ConversationListResponseModel.self,
                    from: JSONSerialization.data(withJSONObject: fields)
                )
            }
            let selected = Set(listResponse.conversations.map(\.conversation_id))
            let confirmedTarget: ExportOverwriteTargetIdentityModel? = {
                guard action == "export-overwrite", CommandLine.arguments.count > 2 else { return nil }
                return ExportOverwriteTargetIdentityModel.probeRegularFile(atPath: CommandLine.arguments[2])
            }()
            var payload = ConversationSyncRequestBuilder.buildExportPayload(
                exportSelectedIds: selected,
                listMeta: listResponse,
                confirmedOverwriteTarget: confirmedTarget
            )
            if action == "export-overwrite-unconfirmed" {
                payload["allow_overwrite"] = true
                payload.removeValue(forKey: "overwrite_target_identity")
            }
            FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: payload))
            return
        }
        if action == "matrix-preview" {
            let obj = try JSONSerialization.jsonObject(with: input) as! [String: Any]
            let catRev = obj["catalog_revision"] as! String
            let savedRev = (obj["saved_revision"] as! NSNumber).uint64Value
            let mode = obj["mode"] as? String ?? "cells"
            let scope: MatrixEditScopePayload = {
                if mode == "row_batch" {
                    let pid = obj["policy_id"] as! String
                    let aids = obj["agent_ids"] as! [String]
                    let b = obj["bool_value"] as! Bool
                    return .rowBatch(policyId: pid, agentIds: aids, value: .bool(b))
                }
                let aid = obj["agent_id"] as! String
                let pid = obj["policy_id"] as! String
                let b = obj["bool_value"] as! Bool
                return .cells([MatrixCellPatchPayload(agent_id: aid, policy_id: pid, value: .bool(b))])
            }()
            let req = MatrixEditPreviewRequestPayload(
                expected_catalog_revision: catRev,
                expected_revision: savedRev,
                scope: scope
            )
            FileHandle.standardOutput.write(try JSONEncoder().encode(req))
            return
        }
        if action == "matrix-commit" {
            let obj = try JSONSerialization.jsonObject(with: input) as! [String: Any]
            let previewData = try JSONSerialization.data(withJSONObject: obj["preview"]!)
            let preview = try JSONDecoder().decode(MatrixEditPreviewPayload.self, from: previewData)
            let mode = obj["mode"] as? String ?? "cells"
            let scope: MatrixEditScopePayload = {
                if mode == "row_batch" {
                    let pid = obj["policy_id"] as! String
                    let aids = obj["agent_ids"] as! [String]
                    let b = obj["bool_value"] as! Bool
                    return .rowBatch(policyId: pid, agentIds: aids, value: .bool(b))
                }
                let aid = obj["agent_id"] as! String
                let pid = obj["policy_id"] as! String
                let b = obj["bool_value"] as! Bool
                return .cells([MatrixCellPatchPayload(agent_id: aid, policy_id: pid, value: .bool(b))])
            }()
            let commit = MatrixEditCommitRequestPayload(
                expected_catalog_revision: preview.catalog_revision,
                expected_revision: preview.base_revision,
                expected_proposal_digest: preview.proposal_digest,
                scope: scope,
                confirmed_force_cells: (obj["confirmed_force_cells"] as? [String]) ?? []
            )
            FileHandle.standardOutput.write(try JSONEncoder().encode(commit))
            return
        }
        var authorization = try JSONDecoder().decode(ConversationAuthShowResponseModel.self, from: input)
        if action == "auth-save-missing-identity" {
            var fields = try JSONSerialization.jsonObject(with: input) as! [String: Any]
            fields.removeValue(forKey: "target_archive_id")
            authorization = try JSONDecoder().decode(ConversationAuthShowResponseModel.self,
                from: JSONSerialization.data(withJSONObject: fields))
        }
        let payload: [String: Any]
        switch action {
        case "auth-save", "auth-save-missing-identity":
            payload = ConversationSyncRequestBuilder.buildAuthSavePayload(
                directionEnabled: true, allowManualSync: true, autoSyncAfterSwitch: true,
                manualSelectedIds: ["manual-fixture"], autoSelectedIds: ["auto-fixture"], authMeta: authorization
            )
        case "auth-revoke":
            let specific = (try? JSONSerialization.jsonObject(with: input) as? [String: Any])?["_specific_ids"] as? [String] ?? []
            payload = ConversationSyncRequestBuilder.buildAuthRevokePayload(
                specificConversationIds: specific,
                authMeta: authorization
            )
        default:
            fatalError("Unknown request fixture")
        }
        FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: payload))
    }
}
