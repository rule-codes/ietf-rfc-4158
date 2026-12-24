public import IETF_RFC_5280

extension IETF.RFC.`4158` {
    public struct Builder: Hashable, Sendable {
        public var anchors: [IETF.RFC.`5280`.TrustAnchor]
        public var intermediates: [IETF.RFC.`5280`.Certificate]
        public var limits: Limits
        public var policy: IETF.RFC.`5280`.Path.Policy

        public init(
            anchors: [IETF.RFC.`5280`.TrustAnchor],
            intermediates: [IETF.RFC.`5280`.Certificate] = [],
            limits: Limits = Limits(),
            policy: IETF.RFC.`5280`.Path.Policy = IETF.RFC.`5280`.Path.Policy()
        ) {
            self.anchors = anchors
            self.intermediates = intermediates
            self.limits = limits
            self.policy = policy
        }
    }
}

extension IETF.RFC.`4158`.Builder {
    public func route(
        to certificate: IETF.RFC.`5280`.Certificate,
        at time: IETF.RFC.`5280`.Time,
        verifying signature: (IETF.RFC.`5280`.Certificate, IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool,
        accepting: (IETF.RFC.`4158`.Route) -> Bool = { _ in true }
    ) throws(IETF.RFC.`4158`.Error) -> IETF.RFC.`4158`.Route {
        var search = IETF.RFC.`4158`.Search(self, time: time)
        switch search.route(through: [certificate], verifying: signature, accepting: accepting) {
        case .found(let route): return route
        case .none where search.refused: throw .refused
        case .none: throw search.best.map { .path($0.error) } ?? .issuer
        case .limit: throw .limit(search.best?.error)
        }
    }
}
