import Foundation

@main
struct EnvironmentRefreshSchedulerTests {
    static func main() {
        var count = 0
        func expect(_ value: Bool, _ message: String) {
            guard value else { fputs("FAIL: \(message)\n", stderr); exit(1) }
            count += 1
        }
        var scheduler = EnvironmentRefreshScheduler()
        let base = Date(timeIntervalSince1970: 1_792_713_600)

        // 1. Immediate initial trigger on first valid context (zero 2-sample delay)
        expect(scheduler.claim(context: nil, now: base, switcherBusy: false) == nil,
               "empty context never starts an observation")
        expect(scheduler.claim(context: "A", now: base, switcherBusy: false) == .initial,
               "first valid context starts initial observation immediately")
        expect(scheduler.isInFlight && scheduler.nextCheck == nil,
               "in-flight observation exposes no timer deadline")
        expect(scheduler.claim(context: "A", now: base.addingTimeInterval(1), switcherBusy: false) == nil,
               "duplicate notifications while in-flight cannot start a second observation")
        scheduler.complete(context: "A", accepted: true, now: base.addingTimeInterval(2),
                           validUntil: base.timeIntervalSince1970 + 60)

        // 2. Pure event-driven silence: zero periodic refreshes at +60s, +300s, +3600s, +86400s
        expect(scheduler.nextCheck == nil, "completed healthy observation schedules no periodic timer")
        for offset in [10.0, 60.0, 61.0, 300.0, 301.0, 3_600.0, 86_400.0] {
            expect(scheduler.claim(context: "A", now: base.addingTimeInterval(offset), switcherBusy: false) == nil,
                   "unchanged context never triggers periodic polling at +\(Int(offset))s")
        }

        // 3. Enriching equivalent startup metadata does not cause a duplicate refresh
        scheduler.adoptEquivalentContext("A;epoch=e1;chain=AI>JP-05;ip=106.178.135.114")
        expect(scheduler.stableContext == "A;epoch=e1;chain=AI>JP-05;ip=106.178.135.114",
               "equivalent enriched context updates stable baseline in place")
        expect(scheduler.claim(context: "A;epoch=e1;chain=AI>JP-05;ip=106.178.135.114",
                               now: base.addingTimeInterval(310), switcherBusy: false) == nil,
               "adopted equivalent context stays silent without polling")

        // 4. Transient unavailable round retains stable context without fabricating a change
        expect(scheduler.claim(context: nil, now: base.addingTimeInterval(320), switcherBusy: false) == nil,
               "transient nil context never triggers a refresh")
        expect(scheduler.stableContext == "A;epoch=e1;chain=AI>JP-05;ip=106.178.135.114",
               "transient nil context preserves last verified stable context")
        expect(scheduler.claim(context: "A;epoch=e1;chain=AI>JP-05;ip=106.178.135.114",
                               now: base.addingTimeInterval(322), switcherBusy: false) == nil,
               "recovering the same context never triggers a false changed or interval refresh")

        // 5. Immediate single-sample .changed trigger on IP / node / chain / epoch change
        expect(scheduler.claim(context: "A;epoch=e1;chain=AI>JP-05;ip=106.178.140.22",
                               now: base.addingTimeInterval(325), switcherBusy: true) == nil,
               "busy switcher defers automatic refresh until ready")
        expect(scheduler.claim(context: "A;epoch=e1;chain=AI>JP-05;ip=106.178.140.22",
                               now: base.addingTimeInterval(326), switcherBusy: false) == .changed,
               "single changed exit IP sample triggers immediate .changed refresh")

        // 6. Superseded mid-flight observation immediately allows newest context without backoff
        scheduler.complete(context: "A;epoch=e1;chain=AI>JP-05;ip=106.178.140.22",
                           accepted: false, now: base.addingTimeInterval(327), superseded: true)
        expect(scheduler.nextCheck == nil, "superseded mid-flight read incurs zero backoff penalty")
        expect(scheduler.claim(context: "A;epoch=e2;chain=AI>JP-11;ip=203.0.113.99",
                               now: base.addingTimeInterval(327), switcherBusy: false) == .changed,
               "newest context starts immediately after superseding older read")

        // 7. Bounded retry on failed observation + immediate override if context changes again
        scheduler.complete(context: "A;epoch=e2;chain=AI>JP-11;ip=203.0.113.99",
                           accepted: false, now: base.addingTimeInterval(328))
        expect(scheduler.claim(context: "A;epoch=e2;chain=AI>JP-11;ip=203.0.113.99",
                               now: base.addingTimeInterval(332), switcherBusy: false) == nil,
               "failed observation respects 5s bounded retry")
        expect(scheduler.claim(context: "A;epoch=e2;chain=AI>JP-11;ip=203.0.113.99",
                               now: base.addingTimeInterval(333), switcherBusy: false) == .retry,
               "failed observation retries at bounded deadline")
        scheduler.complete(context: "A;epoch=e2;chain=AI>JP-11;ip=203.0.113.99",
                           accepted: true, now: base.addingTimeInterval(334))
        expect(scheduler.stableContext == "A;epoch=e2;chain=AI>JP-11;ip=203.0.113.99" && scheduler.nextCheck == nil,
               "recovered observation commits stable context and clears retry deadline")

        // 8. Explicit requestRefresh() triggers one manual refresh on unchanged context
        scheduler.requestRefresh()
        expect(scheduler.claim(context: "A;epoch=e2;chain=AI>JP-11;ip=203.0.113.99",
                               now: base.addingTimeInterval(335), switcherBusy: false) == .manual,
               "explicit refresh request runs once on unchanged context")
        scheduler.complete(context: "A;epoch=e2;chain=AI>JP-11;ip=203.0.113.99",
                           accepted: true, now: base.addingTimeInterval(336))
        expect(scheduler.claim(context: "A;epoch=e2;chain=AI>JP-11;ip=203.0.113.99",
                               now: base.addingTimeInterval(900), switcherBusy: false) == nil,
               "manual refresh leaves no recurring timer behind")

        // 9. Composite event context key reacts to IP, selector chain, epoch, and managed fallback
        let proxyCtx = tagReceiptContext(endpoint: "127.0.0.1:7890", mode: "rule", selectedNode: "海外AI", globalNode: "海外AI")
        let live1 = LiveEgressModel(ip: "106.178.135.114", country: "JP", city: "Tokyo", asn: "AS2516",
                                    observed_at: 1000, vpn_mode: "rule", selected_node: "JP-05",
                                    proxy_chain: ["海外AI", "日本家宽", "JP-05"], context_id: "ctx-1", vpn_epoch_id: "b1:1")
        let key1 = environmentEventContext(proxyContext: proxyCtx, liveEgress: live1, vpnEpochKey: "b1:1")
        expect(key1 != nil, "composite event key builds from proxy + liveEgress")
        var liveSubgroupChanged = live1
        liveSubgroupChanged.proxy_chain = ["海外AI", "日本家宽", "JP-11"]
        expect(environmentEventContext(proxyContext: proxyCtx, liveEgress: liveSubgroupChanged, vpnEpochKey: "b1:1") != key1,
               "nested sub-group selector change alters composite event key even when top-level node is unchanged")
        let liveRedialChanged = LiveEgressModel(ip: "106.178.140.22", country: "JP", city: "Tokyo", asn: "AS2516",
                                                observed_at: 1005, vpn_mode: "rule", selected_node: "JP-05",
                                                proxy_chain: ["海外AI", "日本家宽", "JP-05"], context_id: "ctx-1", vpn_epoch_id: "b1:1")
        expect(environmentEventContext(proxyContext: proxyCtx, liveEgress: liveRedialChanged, vpnEpochKey: "b1:1") != key1,
               "upstream PPPoE/NAT exit IP change alters composite event key even when VPN node and chain are unchanged")
        expect(environmentEventContext(proxyContext: nil, liveEgress: liveRedialChanged, vpnEpochKey: nil) != nil,
               "managed/live egress provides valid event context even before TAG proxy snapshot")
        expect(environmentEventContext(proxyContext: nil, liveEgress: nil, vpnEpochKey: "b1:1",
                                       fallbackExitIP: "106.178.162.98", vpnSourceMode: "external",
                                       allowDirectFallback: false) == nil,
               "transient sampler gap in external VPN mode must never synthesize direct|host-unproxied")
        expect(environmentEventContext(proxyContext: nil, liveEgress: nil, vpnEpochKey: nil,
                                       fallbackExitIP: nil, vpnSourceMode: "external",
                                       allowDirectFallback: true) == "direct|host-unproxied",
               "confirmed unproxied external mode still produces direct|host-unproxied")

        print("EnvironmentRefreshSchedulerTests: \(count) assertions passed")
    }
}
