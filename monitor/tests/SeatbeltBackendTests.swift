import Foundation

@main
struct SeatbeltBackendTests {
    static func require(_ condition: Bool, _ message: String) {
        precondition(condition, message)
    }

    static func main() throws {
        let decoder = JSONDecoder()
        var facts: [String: Any] = [
            "backend": "pf_kernel", "configured_entries": ["claude"],
            "protected_pids": [4101], "unprotected_pids": [], "uncovered_boundaries": [],
            "server_identity_verified": true, "gateway_endpoint_protection_verified": true,
            "gateway_endpoint_protection_method": "xnu_pf_dual_anchor_broker_verified"
        ]
        func scope() throws -> BackendCoverageScopeModel {
            try decoder.decode(BackendCoverageScopeModel.self,
                               from: JSONSerialization.data(withJSONObject: facts))
        }
        require(try scope().allDiscoveredProtected, "current PF Kernel proof remains usable")
        for backend in ["seatbelt", "nono", "network_extension", "network-extension", "ne", "legacy_ne", "future_backend"] {
            facts["backend"] = backend
            let decoded = try scope()
            require(decoded.backend == backend, "legacy facts remain readable for diagnosis")
            require(!decoded.allDiscoveredProtected, "retired or unknown backend cannot claim current coverage")
        }
        facts["backend"] = "pf_kernel"
        facts["server_identity_verified"] = false
        facts["gateway_endpoint_protection_verified"] = false
        require(try !scope().allDiscoveredProtected, "missing endpoint evidence cannot claim protection")
        facts["server_identity_verified"] = true
        facts["gateway_endpoint_protection_verified"] = true
        facts["unprotected_pids"] = [4102]
        require(try !scope().allDiscoveredProtected, "ordinary discovery does not imply protected coverage")
        facts["unprotected_pids"] = []
        facts.removeValue(forKey: "configured_entries")
        require(try !scope().allDiscoveredProtected, "incomplete legacy facts cannot claim protection")
        print("SeatbeltBackendTests: current PF coverage retained; retired Seatbelt/NE, unknown and incomplete evidence rejected")
    }
}
