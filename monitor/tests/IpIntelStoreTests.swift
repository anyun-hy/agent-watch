import Foundation

@main
struct IpIntelStoreTests {
    @MainActor
    static func main() {
        func expect(_ value: Bool, _ message: String) {
            guard value else { fputs("FAIL: \(message)\n", stderr); exit(1) }
        }

        // 1. Page restoration & Plan B 6-page sidebar contracts
        expect(Page.environment.rawValue == "环境与网络诊断", "home page renamed to 环境与网络诊断")
        expect(Page.vpn.rawValue == "VPN 与节点", "dedicated VPN page added")
        expect(Page.protection.rawValue == "保护与设置", "protection page renamed to 保护与设置")
        expect(Page.network.rawValue == "连接与进程", "network & processes merged into 连接与进程")
        expect(Page.restored("后台保护") == .protection, "legacy 后台保护 restores to .protection")
        expect(Page.restored("网络全景诊断") == .environment, "legacy 网络全景诊断 restores to .environment")
        expect(Page.restored("AI 连通检测") == .environment, "legacy AI 连通检测 restores to .environment")
        expect(Page.restored("泄漏检测") == .environment, "legacy 泄漏检测 restores to .environment")
        expect(Page.restored("IP 评分") == .environment, "legacy IP 评分 restores to .environment")
        expect(Page.restored("代理与连接") == .network && Page.restored("进程活动") == .network, "legacy connection/process pages restore to .network")
        expect(Page.orderedPages == [.environment, .switcher, .vpn, .protection, .network, .events], "Plan B 6-page layout matches exact order")

        // 2. IpIntelStore fixture & validation contracts
        let store = IpIntelStore(isFixture: true)
        expect(store.currentReport?.isComplete == true, "fixture store loads complete IP intelligence report")
        expect((store.currentReport?.score?.value ?? 0) >= 90, "residential fixture scores excellent")
        expect(store.currentReport?.usage?.native_status == "native", "native IP status preserved")
        expect(store.currentReport?.rpki?.status == "valid", "RPKI status decoded")

        store.focusAndQuery("127.0.0.1")
        expect(store.errorMessage != nil, "loopback IP rejected without network")

        store.focusAndQuery("8.8.8.8")
        expect(store.selectedIP == "8.8.8.8", "public IP query updates selected IP")
        expect(store.currentReport?.is_datacenter == true, "datacenter IP profile decoded")
        expect((store.currentReport?.score?.value ?? 100) < 80, "datacenter IP receives itemized deduction")

        // 3. BGP Routing Topology & Per-Node Network Address contracts
        expect(PanoramaFocusSection.allCases.contains(.bgpTopology), "PanoramaFocusSection includes BGP 路由拓扑 tab")
        expect(PanoramaFocusSection.bgpTopology.rawValue == "BGP 路由拓扑", "BGP tab title matches exact Chinese label")
        store.queryBgpTopology(ip: "8.8.8.8", date: nil, force: false)
        let bgp = store.currentBgpReport
        expect(bgp?.isComplete == true, "fixture BGP topology loads cleanly")
        expect(bgp?.origin?.asn == 2516 && bgp?.origin?.short_address.contains("Tokyo") == true, "Origin AS includes network address")
        let zayoCount = (bgp?.secondUpstreams ?? []).filter { $0.asn == 6461 }.count
        expect(zayoCount == 1, "Second-hop Tier-1 Zayo AS6461 is deduplicated")
        expect((bgp?.allNodesOrdered ?? []).allSatisfy { !$0.registered_address.isEmpty && !$0.short_address.isEmpty },
               "Every topology node exposes non-empty short and registered network addresses")

        // 4. Canonical City & UpdateStatusReceipt release_notes / archive_size contracts
        expect(SlotPassportModel.canonicalDisplayCity(countryCode: "JP", region: nil, rawCity: "Hatsudai") == "Tokyo",
               "Hatsudai ward normalizes to canonical city Tokyo even when region is nil")
        let updateJson = """
        {"status":"staged","version":"4.5.8","build":512,"current_version":"4.5.7","current_build":511,"release_notes":"- 新增 BGP 路由拓扑与网络所属地址","archive_size":15728640,"staged_dir":"/tmp"}
        """.data(using: .utf8)!
        let decodedUpdate = try? JSONDecoder().decode(UpdateStatusReceipt.self, from: updateJson)
        expect(decodedUpdate?.isAvailable == true && decodedUpdate?.validStagedDir == "/tmp" && decodedUpdate?.archiveSizeLabel == "15.0 MB" && decodedUpdate?.release_notes?.contains("BGP") == true,
               "UpdateStatusReceipt decodes staged status, staged_dir, release_notes, and archive_size")

        print("IpIntelStoreTests: 22 assertions passed")
    }
}
