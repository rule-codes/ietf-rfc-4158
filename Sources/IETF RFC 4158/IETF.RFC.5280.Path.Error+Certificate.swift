import Cardinal
import IETF_RFC_5280

extension IETF.RFC.`5280`.Path.Error {
    var certificate: Cardinal? {
        switch self {
        case .empty, .anchorNotYetValid, .anchorExpired: nil

        case .repeatedCertificate(let certificate), .signature(let certificate), .notYetValid(let certificate), .expired(let certificate),
            .issuer(let certificate),
            .notCertificateAuthority(let certificate), .pathLength(let certificate), .keyCertSign(let certificate),
            .duplicateExtension(let certificate, _), .criticalExtension(let certificate, _),
            .nameNotPermitted(let certificate, _), .nameExcluded(let certificate, _),
            .policy(let certificate), .anyPolicyMapping(let certificate), .repeatedPolicy(let certificate),
            .malformedName(let certificate, _), .malformedExtension(let certificate, _),
            .revocationUndetermined(let certificate), .revoked(let certificate, _), .noRevAvail(let certificate), .nameComparisons(let certificate):
            certificate
        }
    }
}
