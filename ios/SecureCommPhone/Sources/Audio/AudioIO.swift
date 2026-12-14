import Foundation
import AVFoundation

/// Capture + playback. The hardware format on iOS is typically 44.1/48 kHz float, so
/// capture converts to 16 kHz mono Int16 (20 ms = 320 samples = 640 bytes) and
/// playback converts 16 kHz Int16 back to the hardware output format.
final class AudioIO {
    static let sampleRate = 16000.0
    static let frameSamples = 320
    static let frameBytes = 640

    private let engine = AVAudioEngine()
    private let player = AVAudioPlayerNode()
    private let wireFormat = AVAudioFormat(commonFormat: .pcmFormatInt16, sampleRate: AudioIO.sampleRate,
                                           channels: 1, interleaved: true)!
    private var captureConverter: AVAudioConverter?
    private var playConverter: AVAudioConverter?
    private var playFormat: AVAudioFormat?

    private let accLock = NSLock()
    private var accumulator = [UInt8]()
    private let playLock = NSLock()
    private var running = false

    // Jitter buffer bound. AVAudioPlayerNode plays scheduled buffers back to
    // back and never drops, so without a cap any build-up (startup burst,
    // clock drift, a network batch) becomes permanent added latency that only
    // grows over the call. We track buffers scheduled-but-not-yet-played and,
    // when the backlog drifts past the cap, flush and resync to live so the
    // delay stays bounded (~ maxPendingFrames * 20 ms).
    private let pendingLock = NSLock()
    private var pendingFrames = 0
    private let maxPendingFrames = 6   // ~120 ms ceiling before resync

    var onFrame: (([UInt8]) -> Void)?

    static func requestMicPermission(_ done: @escaping (Bool) -> Void) {
        if #available(iOS 17.0, *) {
            AVAudioApplication.requestRecordPermission { done($0) }
        } else {
            AVAudioSession.sharedInstance().requestRecordPermission { done($0) }
        }
    }

    func start() throws {
        let session = AVAudioSession.sharedInstance()
        try session.setCategory(.playAndRecord, mode: .voiceChat,
                                options: [.defaultToSpeaker, .allowBluetooth])
        try? session.setPreferredSampleRate(AudioIO.sampleRate)
        try session.setActive(true)

        // Playback path
        engine.attach(player)
        let outFmt = engine.mainMixerNode.outputFormat(forBus: 0)
        guard outFmt.sampleRate > 0 else { throw NetError.msg("no audio output format") }
        playFormat = outFmt
        playConverter = AVAudioConverter(from: wireFormat, to: outFmt)
        engine.connect(player, to: engine.mainMixerNode, format: outFmt)

        // Capture path
        let input = engine.inputNode
        let hw = input.outputFormat(forBus: 0)
        guard hw.sampleRate > 0, hw.channelCount > 0 else { throw NetError.msg("no audio input available") }
        captureConverter = AVAudioConverter(from: hw, to: wireFormat)
        input.installTap(onBus: 0, bufferSize: 1024, format: hw) { [weak self] buf, _ in
            self?.capture(buf)
        }

        engine.prepare()
        try engine.start()
        player.play()
        running = true
    }

    func stop() {
        guard running else { return }
        running = false
        engine.inputNode.removeTap(onBus: 0)
        player.stop()
        engine.stop()
        pendingLock.lock(); pendingFrames = 0; pendingLock.unlock()
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
    }

    // MARK: capture

    private func capture(_ buf: AVAudioPCMBuffer) {
        guard running, let conv = captureConverter, buf.frameLength > 0 else { return }
        let ratio = AudioIO.sampleRate / buf.format.sampleRate
        let cap = AVAudioFrameCount(Double(buf.frameLength) * ratio) + 32
        guard let out = AVAudioPCMBuffer(pcmFormat: wireFormat, frameCapacity: cap) else { return }
        var supplied = false
        var err: NSError?
        let status = conv.convert(to: out, error: &err) { _, inStatus in
            if supplied { inStatus.pointee = .noDataNow; return nil }
            supplied = true
            inStatus.pointee = .haveData
            return buf
        }
        guard status != .error, out.frameLength > 0, let ch = out.int16ChannelData else { return }
        let bytes = UnsafeBufferPointer(start: UnsafeRawPointer(ch[0]).assumingMemoryBound(to: UInt8.self),
                                        count: Int(out.frameLength) * 2)
        accLock.lock()
        accumulator.append(contentsOf: bytes)
        var frames = [[UInt8]]()
        while accumulator.count >= AudioIO.frameBytes {
            frames.append(Array(accumulator[0..<AudioIO.frameBytes]))
            accumulator.removeFirst(AudioIO.frameBytes)
        }
        accLock.unlock()
        for f in frames { onFrame?(f) }
    }

    // MARK: playback

    /// `pcm` is 640 bytes of 16 kHz mono Int16 little-endian.
    func play(_ pcm: [UInt8]) {
        guard running, pcm.count == AudioIO.frameBytes,
              let conv = playConverter, let outFmt = playFormat else { return }
        guard let src = AVAudioPCMBuffer(pcmFormat: wireFormat, frameCapacity: AVAudioFrameCount(AudioIO.frameSamples)),
              let dst = src.int16ChannelData else { return }
        src.frameLength = AVAudioFrameCount(AudioIO.frameSamples)
        pcm.withUnsafeBytes { memcpy(dst[0], $0.baseAddress!, AudioIO.frameBytes) }
        let ratio = outFmt.sampleRate / AudioIO.sampleRate
        let cap = AVAudioFrameCount(Double(AudioIO.frameSamples) * ratio) + 32
        guard let out = AVAudioPCMBuffer(pcmFormat: outFmt, frameCapacity: cap) else { return }
        playLock.lock()
        var supplied = false
        var err: NSError?
        let status = conv.convert(to: out, error: &err) { _, inStatus in
            if supplied { inStatus.pointee = .noDataNow; return nil }
            supplied = true
            inStatus.pointee = .haveData
            return src
        }
        playLock.unlock()
        guard status != .error, out.frameLength > 0 else { return }

        // Bound the backlog: if we've drifted too far behind live, drop the
        // stale queue and resync. stop() clears scheduled buffers; play()
        // restarts the node. Fires only on drift, so steady state is glitch-free.
        pendingLock.lock()
        if pendingFrames > maxPendingFrames {
            player.stop()
            pendingFrames = 0
            player.play()
        }
        pendingFrames += 1
        pendingLock.unlock()

        player.scheduleBuffer(out, completionCallbackType: .dataPlayedBack) { [weak self] _ in
            guard let self = self else { return }
            self.pendingLock.lock()
            if self.pendingFrames > 0 { self.pendingFrames -= 1 }
            self.pendingLock.unlock()
        }
    }
}
