import IETF_RFC_5280
import ISO_8824_1

extension IETF.RFC.`4158` {
    struct Candidate {
        let certificate: IETF.RFC.`5280`.Certificate
        let entity: IETF.RFC.`5280`.TrustAnchor
        let key: ISO.`8824`.`1`.OctetString?
    }
}

extension IETF.RFC.`4158`.Candidate {
    init(_ certificate: IETF.RFC.`5280`.Certificate) {
        self.init(
            certificate: certificate,
            entity: IETF.RFC.`5280`.TrustAnchor(subject: certificate),
            key: Self.value(
                IETF.RFC.`5280`.SubjectKeyIdentifier.extensionID,
                of: certificate,
                as: IETF.RFC.`5280`.SubjectKeyIdentifier.init
            )?.keyIdentifier
        )
    }

    static func ranked(
        _ candidates: [Self],
        for certificate: IETF.RFC.`5280`.Certificate,
        at time: IETF.RFC.`5280`.Time
    ) -> [Self] {
        let key = value(
            IETF.RFC.`5280`.AuthorityKeyIdentifier.extensionID,
            of: certificate,
            as: IETF.RFC.`5280`.AuthorityKeyIdentifier.init
        )?.keyIdentifier
        let ranks = candidates.enumerated().map { offset, candidate in
            let validity = candidate.certificate.tbsCertificate.validity
            let match = key == nil || candidate.key == nil ? 1 : key == candidate.key ? 0 : 2
            let isCurrent = validity.notBefore <= time && time <= validity.notAfter
            return (match: match, lapse: isCurrent ? 0 : 1, start: validity.notBefore, offset: offset)
        }
        return
            ranks
            .sorted { left, right in
                if left.match != right.match { return left.match < right.match }
                if left.lapse != right.lapse { return left.lapse < right.lapse }
                if left.start != right.start { return left.start > right.start }
                return left.offset < right.offset
            }
            .map { candidates[$0.offset] }
    }

    static func value<Value>(
        _ identifier: ISO.`8824`.`1`.ObjectIdentifier,
        of certificate: IETF.RFC.`5280`.Certificate,
        as decode: (IETF.RFC.`5280`.Extension) throws(ISO.`8824`.`1`.Error) -> Value
    ) -> Value? {
        guard let found = certificate.tbsCertificate.extensions.first(where: { $0.extnID == identifier }) else { return nil }
        do throws(ISO.`8824`.`1`.Error) {
            return try decode(found)
        } catch {
            return nil
        }
    }
}
