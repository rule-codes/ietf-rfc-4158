public import Cardinal

extension IETF.RFC.`4158` {
    public struct Limits: Hashable, Sendable {
        public var certificates: Cardinal
        public var paths: Cardinal

        public init(certificates: Cardinal = 10, paths: Cardinal = 100) {
            self.certificates = certificates
            self.paths = paths
        }
    }
}
