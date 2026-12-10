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
        request.adapter == "safari-converter"
    else {
        exit(1)
    }
    guard request.stage != "match" else {
        FileHandle.standardError.write(
            Data("WebKit request application is unavailable\n".utf8)
        )
        exit(1)
    }

    let result = ContentBlockerConverter().convertArray(
        rules: [request.input],
        safariVersion: SafariVersion(26),
        advancedBlocking: false
    )
    let observation: Observation
    if request.stage == "compile" || request.stage == "translate" {
        if result.errorsCount == 0 && result.safariRulesCount == 1 {
            observation = Observation(accepted: true, reason: nil)
        } else {
            observation = Observation(
                accepted: false,
                reason: "safari-conversion-rejected"
            )
        }
    } else {
        observation = Observation(
            accepted: false,
            reason: "not-safari-conversion"
        )
    }
    let response = Response(v: 1, id: request.id, observation: observation)
    guard let data = try? encoder.encode(response) else {
        exit(1)
    }
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data([0x0a]))
}
