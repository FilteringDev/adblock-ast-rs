import ContentBlockerConverter
import Foundation

private struct Request: Decodable {
    let v: Int
    let id: String
    let adapter: String
    let stage: String
    let input: String
}

private struct Observation: Encodable {
    let accepted: Bool
    let reason: String?
    let normalized: String?
    let issues: [String]?
}

private struct Response: Encodable {
    let v: Int
    let id: String
    let observation: Observation
}

private let decoder = JSONDecoder()
private let encoder = JSONEncoder()

while let line = readLine() {
    guard
        let request = try? decoder.decode(Request.self, from: Data(line.utf8)),
        request.v == 1,
        request.adapter == "safari-extended-css"
    else {
        exit(1)
    }

    let result = ContentBlockerConverter().convertArray(
        rules: [request.input],
        safariVersion: SafariVersion(26),
        advancedBlocking: true
    )
    let native = result.errorsCount == 0 && result.safariRulesCount > 0
    let advanced = result.errorsCount == 0 && result.advancedRulesCount > 0
    let observation: Observation
    switch request.stage {
    case "recognize":
        observation = Observation(
            accepted: native || advanced,
            reason: native || advanced ? nil : "safari-rejected",
            normalized: nil,
            issues: nil
        )
    case "parse":
        observation = Observation(
            accepted: native || advanced,
            reason: native || advanced ? nil : "safari-rejected",
            normalized: nil,
            issues: nil
        )
    case "normalize":
        observation = Observation(
            accepted: native || advanced,
            reason: native || advanced ? nil : "safari-rejected",
            normalized: advanced ? result.advancedRulesText : "native",
            issues: nil
        )
    case "analyze":
        observation = advanced
            ? Observation(
                accepted: false,
                reason: "advanced-runtime-required",
                normalized: nil,
                issues: ["advanced-runtime-required"]
            )
            : Observation(
                accepted: native,
                reason: native ? nil : "safari-rejected",
                normalized: nil,
                issues: native ? [] : ["invalid"]
            )
    default:
        observation = Observation(
            accepted: false,
            reason: "unsupported-stage",
            normalized: nil,
            issues: nil
        )
    }
    let response = Response(v: 1, id: request.id, observation: observation)
    guard let data = try? encoder.encode(response) else {
        exit(1)
    }
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data([0x0a]))
}
