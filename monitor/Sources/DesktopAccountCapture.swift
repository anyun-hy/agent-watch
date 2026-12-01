import Foundation

/// A user-requested reading. The token binds a save to the observed desktop
/// session. It is kept in memory and never displayed or included in argv.
struct DesktopAccountCapture: Decodable {
    let state: String
    let detail: String
    var display_name: String?
    var email: String?
    var plan_type: String?
    var device_id_short: String?
    var slot: String?
    var source_token: String?
    var offline_bundle: Bool?
    var observedAt = Date()

    enum CodingKeys: String, CodingKey {
        case state, detail, display_name, email, plan_type, device_id_short, slot, source_token, offline_bundle
    }

    var label: String? {
        let fields = [display_name, email].compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
        let names = fields.filter { !$0.isEmpty }
        guard let first = names.first else { return nil }
        if names.count > 1, names[1] != first { return first + " · " + names[1] }
        return first
    }

    var canSave: Bool { state == "logged_in" && label != nil && source_token?.isEmpty == false }

    static func checkedReceipt(_ data: Data) throws -> Data {
        if let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
           object["status"] as? String == "error" {
            throw NSError(domain: "Switcher", code: 4, userInfo: [
                NSLocalizedDescriptionKey: object["message"] as? String ?? "后台未完成账号操作。"
            ])
        }
        return data
    }

    static func read(_ product: MonitoredProduct) throws -> Self {
        let arg = product == .claude ? "claude" : "chatgpt"
        let data = try SwitcherCommandRunner.run(["account", "identity", "--product", arg])
        return try JSONDecoder().decode(Self.self, from: checkedReceipt(data))
    }
}
