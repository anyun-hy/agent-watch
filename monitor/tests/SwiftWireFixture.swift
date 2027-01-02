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
        if action == "export" || action == "export-overwrite" || action == "export-missing-source" {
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
            let payload = ConversationSyncRequestBuilder.buildExportPayload(
                exportSelectedIds: selected,
                listMeta: listResponse,
                allowOverwrite: action == "export-overwrite"
            )
            FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: payload))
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
            payload = ConversationSyncRequestBuilder.buildAuthRevokePayload(authMeta: authorization)
        default:
            fatalError("Unknown request fixture")
        }
        FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: payload))
    }
}
