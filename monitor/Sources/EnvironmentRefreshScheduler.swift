import Foundation

/// Event-driven coordinator for full environment synchronization.
/// Triggers once on initial verified context and thereafter only when the
/// composite network context (proxy/node/selector-chain/epoch/exit-IP) changes
/// or an explicit refresh is requested — never on a periodic timer.
struct EnvironmentRefreshScheduler {
    enum Trigger: Equatable { case initial, changed, manual, retry }
    private(set) var stableContext: String?
    private var refreshRequested = false
    private var retryAfter: Date?
    private var retryContext: String?
    private var failures = 0
    private(set) var inFlight = false
    var isInFlight: Bool { inFlight }
    var nextCheck: Date? { inFlight ? nil : retryAfter }

    mutating func requestRefresh() {
        refreshRequested = true
        retryAfter = nil
        retryContext = nil
    }

    /// Adopts an enriched key describing the already-verified network state
    /// without firing a duplicate observation round.
    mutating func adoptEquivalentContext(_ context: String) {
        guard !context.isEmpty, stableContext != nil, !inFlight, !refreshRequested, retryAfter == nil else {
            return
        }
        stableContext = context
    }

    mutating func claim(context: String?, now: Date, switcherBusy: Bool, observedAt: Date? = nil) -> Trigger? {
        _ = observedAt
        guard !inFlight, !switcherBusy else { return nil }
        guard let context, !context.isEmpty else { return nil }
        let trigger: Trigger
        if refreshRequested {
            trigger = stableContext == nil ? .initial : .manual
        } else if let retryAfter {
            if let retryContext, context != retryContext {
                self.retryAfter = nil
                self.retryContext = nil
                failures = 0
                if stableContext == nil {
                    trigger = .initial
                } else if stableContext != context {
                    trigger = .changed
                } else {
                    return nil
                }
            } else {
                guard now >= retryAfter else { return nil }
                trigger = .retry
            }
        } else if stableContext == nil {
            trigger = .initial
        } else if stableContext != context {
            trigger = .changed
        } else {
            return nil
        }
        inFlight = true
        refreshRequested = false
        return trigger
    }

    mutating func complete(context: String?, accepted: Bool, now: Date, validUntil: Double? = nil, superseded: Bool = false) {
        _ = validUntil
        inFlight = false
        if superseded {
            retryAfter = nil
            retryContext = nil
            failures = 0
            return
        }
        guard accepted, let context, !context.isEmpty else {
            failures += 1
            retryContext = context
            retryAfter = now.addingTimeInterval(min(30, Double(5 * (1 << min(failures - 1, 2)))))
            return
        }
        stableContext = context
        retryAfter = nil
        retryContext = nil
        failures = 0
    }
}
