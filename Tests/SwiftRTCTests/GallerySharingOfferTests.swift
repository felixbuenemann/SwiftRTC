import Foundation
import Testing
@testable import SwiftRTC

@Test func galleryOfferIncludesDistinctSharingAndDataSections() throws {
    let session = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: true,
        additionalReceiveVideoSections: 9, additionalSendReceiveVideoSections: 5,
        receiveVideoRTX: true, receiveOnlySharingVideo: true, advertiseDataWireSSRC: true))
    let offer = try session.makeOffer()
    let sections = offer.components(separatedBy: "m=").dropFirst().map { $0.components(separatedBy: "\r\n") }
    #expect(sections.count == 13)
    let mids = sections.compactMap { $0.first { $0.hasPrefix("a=mid:") } }
    #expect(mids.count == 13 && Set(mids).count == 13)
    #expect(offer.contains("a=group:BUNDLE " + (0...12).map(String.init).joined(separator: " ") + "\r\n"))
    let sharing = try #require(sections.first { $0.contains("a=mid:11") })
    #expect(sharing[0].hasPrefix("video "))
    #expect(sharing.contains("a=recvonly") && sharing.contains("a=label:applicationsharing-video"))
    #expect(sharing.contains("a=rtpmap:99 rtx/90000") && sharing.contains("a=fmtp:99 apt=107"))
    #expect(!sharing.contains { $0.hasPrefix("a=ssrc:") })
    let data = try #require(sections.first { $0.contains("a=mid:12") })
    #expect(data[0].hasPrefix("application ") && data.contains("a=sctp-port:5000"))
    let range = try #require(data.first { $0.hasPrefix("a=x-ssrc-range:") })
    let values = range.dropFirst("a=x-ssrc-range:".count).split(separator: "-")
    #expect(values.count == 2 && values[0] == values[1])
    let dataSSRC = try #require(UInt32(values[0]))
    let sendSSRCs = sections.flatMap { $0 }.filter { $0.hasPrefix("a=ssrc:") }.compactMap { UInt32($0.dropFirst(7).split(separator: " ")[0]) }
    let dataSSRCIsDistinct = dataSSRC > 1 && !sendSSRCs.contains(dataSSRC)
    #expect(dataSSRCIsDistinct)
    var answer = offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
        .replacingOccurrences(of: "a=recvonly", with: "a=sendonly")
    for mid in 1...11 { answer = answer.replacingOccurrences(of: "a=mid:\(mid)\r\n", with: "a=mid:\(mid)\r\na=x-ssrc-range:\(mid * 1000)-\(mid * 1000 + 99)\r\n") }
    answer += "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
    let parsed = try RTCSDP(answer: answer, dataChannelOffered: true, receiveVideoRTX: true)
    #expect(parsed.videos.count == 11 && parsed.videos.contains { $0.mid == "11" && $0.canReceive })
    let sharingPacket = RTCSRTP.Audio(payload: Data([0x65, 1]), timestamp: 1, sequence: 1, ssrc: 11000, payloadType: 107)
    #expect(parsed.incomingVideo(for: sharingPacket)?.mid == "11")

    let unboundedAnswer = answer.replacingOccurrences(of: "a=x-ssrc-range:11000-11099\r\n", with: "")
    let unbounded = try RTCSDP(answer: unboundedAnswer, dataChannelOffered: true, receiveVideoRTX: true)
    let taggedShare = RTCSRTP.Audio(payload: sharingPacket.payload, timestamp: 1, sequence: 1, ssrc: 12000,
                                   payloadType: 107, extensions: [1: Data("11".utf8)])
    let untaggedShare = RTCSRTP.Audio(payload: sharingPacket.payload, timestamp: 1, sequence: 1, ssrc: 12000, payloadType: 107)
    let cameraPacket = RTCSRTP.Audio(payload: sharingPacket.payload, timestamp: 1, sequence: 1, ssrc: 1000, payloadType: 107)
    #expect(unbounded.incomingVideo(for: taggedShare)?.mid == "11")
    #expect(unbounded.incomingVideo(for: untaggedShare) == nil)
    #expect(unbounded.incomingVideo(for: cameraPacket)?.mid == "1")
    let receiver = try SwiftRTCEngine(videoEnabled: true, dataChannelEnabled: true,
        additionalReceiveVideoSections: 9, additionalSendReceiveVideoSections: 5, receiveVideoRTX: true,
        receiveOnlySharingVideo: true, advertiseDataWireSSRC: true)
    _ = try receiver.applyAnswer(unboundedAnswer)
    #expect(try !receiver.receiveVideo(untaggedShare, now: 1))
    #expect(try receiver.receiveVideo(taggedShare, now: 2))
    #expect(try receiver.receiveVideo(untaggedShare, now: 3))
    var conflictingShare = taggedShare
    conflictingShare.extensions[1] = Data("1".utf8)
    #expect(try !receiver.receiveVideo(conflictingShare, now: 4))
    _ = receiver.retireIncomingVideo(mid: "11")
    #expect(try !receiver.receiveVideo(untaggedShare, now: 5))

    let explicitAnswer = unboundedAnswer.replacingOccurrences(of: "a=mid:11\r\n", with: "a=mid:11\r\na=ssrc:12000 cname:presenter\r\n")
    let explicit = try RTCSDP(answer: explicitAnswer, dataChannelOffered: true, receiveVideoRTX: true)
    #expect(explicit.incomingVideo(for: untaggedShare)?.mid == "11")
    #expect(explicit.incomingVideo(for: sharingPacket) == nil)
}

@Test func sharingAndDataOptionsRemainOptInAndBounded() throws {
    let legacy = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: true)).makeOffer()
    #expect(!legacy.contains("applicationsharing-video") && !legacy.contains("a=x-ssrc-range:"))
    #expect(throws: SwiftRTCError.self) { try NativeRTCSession(configuration: .init(videoEnabled: false, receiveOnlySharingVideo: true)) }
    #expect(throws: SwiftRTCError.self) { try NativeRTCSession(configuration: .init(dataChannelEnabled: false, advertiseDataWireSSRC: true)) }
    #expect(throws: SwiftRTCError.self) { try NativeRTCSession(configuration: .init(additionalReceiveVideoSections: 19, receiveOnlySharingVideo: true)) }
}

@Test func reservedSharingSenderDoesNotChangeActualCameraSender() throws {
    let session = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: true,
        additionalReceiveVideoSections: 9, additionalSendReceiveVideoSections: 5, receiveVideoRTX: true,
        receiveOnlySharingVideo: true, advertiseDataWireSSRC: true, reserveSharingSender: true))
    let offer = try session.makeOffer()
    let sections = offer.components(separatedBy: "m=").dropFirst().map { $0.components(separatedBy: "\r\n") }
    let sharing = try #require(sections.first { $0.contains("a=mid:11") })
    #expect(sharing.contains("a=sendrecv") && sharing.contains("a=label:applicationsharing-video"))
    let sharingSources = Set(sharing.filter { $0.hasPrefix("a=ssrc:") }.compactMap { UInt32($0.dropFirst(7).split(separator: " ")[0]) })
    #expect(sharingSources.count == 1)
    #expect(sharing.contains("a=msid:- sharing"))
    #expect(!sharing.contains { $0.hasPrefix("a=ssrc-group:FID") })
    let otherSources = Set(sections.filter { !$0.contains("a=mid:11") }.flatMap { $0 }.filter { $0.hasPrefix("a=ssrc:") }.compactMap { UInt32($0.dropFirst(7).split(separator: " ")[0]) })
    let data = try #require(sections.first { $0.contains("a=mid:12") })
    let raw = try #require(data.first { $0.hasPrefix("a=x-ssrc-range:") })
    let dataID = try #require(UInt32(raw.dropFirst("a=x-ssrc-range:".count).split(separator: "-")[0]))
    let distinct = sharingSources.isDisjoint(with: otherSources) && !sharingSources.contains(dataID)
    #expect(distinct)
    var answer = offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
        .replacingOccurrences(of: "a=recvonly", with: "a=sendonly")
    var parts = answer.components(separatedBy: "m=video ")
    parts[1] = parts[1].replacingOccurrences(of: "9 UDP/TLS/RTP/SAVPF", with: "0 UDP/TLS/RTP/SAVPF")
    answer = parts.joined(separator: "m=video ") + "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
    _ = try session.applyAnswer(answer)
    #expect(session.negotiatedVideo?.canSend == false)
    #expect(session.negotiatedVideo?.canReceive == true)
    #expect(throws: SwiftRTCError.self) { try NativeRTCSession(configuration: .init(reserveSharingSender: true)) }
}
