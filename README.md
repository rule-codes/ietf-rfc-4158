# ietf-rfc-4158

An independent implementation of IETF RFC 4158. Not affiliated with, endorsed by or certified by the IETF.

RFC 4158: building a certification path from a set of certificates.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-4158", branch: "main")`
- `.product(name: "IETF RFC 4158", package: "ietf-rfc-4158")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 4158` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_4158

- `IETF.RFC.4158` (enum)
- `IETF.RFC.4158.Builder` (struct)
- `IETF.RFC.4158.Error` (enum)
- `IETF.RFC.4158.Limits` (struct)
- `IETF.RFC.4158.Route` (struct)
