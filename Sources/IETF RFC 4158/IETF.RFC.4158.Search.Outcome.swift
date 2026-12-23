import Cardinal
import IETF_RFC_5280

extension IETF.RFC.`4158`.Search {
    enum Outcome {
        case found(IETF.RFC.`4158`.Route)
        case none
        case limit
    }
}
