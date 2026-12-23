public import IETF_RFC_5280

extension IETF.RFC.`4158` {
    public enum Error: Swift.Error, Hashable {
        case issuer
        case refused
        case path(IETF.RFC.`5280`.Path.Error)
        case limit(IETF.RFC.`5280`.Path.Error?)
    }
}
