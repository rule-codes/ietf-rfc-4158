public import IETF_RFC_5280

extension IETF.RFC.`4158` {
    public struct Route: Hashable, Sendable {
        public let anchor: IETF.RFC.`5280`.TrustAnchor
        public let path: IETF.RFC.`5280`.Path
    }
}
