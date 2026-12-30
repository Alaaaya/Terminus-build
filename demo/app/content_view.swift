import AVFoundation
import SwiftUI
import UIKit

struct ContentView: View {
    private enum Phase: Int {
        case idle = 0
        case kaslr = 1
        case exploit = 2
        case find = 3
        case remote = 4        // remotecall'ing... (1/3)
        case done = 5
        case failed = 6
        case remote2 = 7       // remotecall'ing... (2/3)
        case remote3 = 8       // remotecall'ing... (3/3)
    }

    @State private var phase: Phase = .idle
    @State private var failureDetail = ""
    @AppStorage("runMode") private var runMode: String = "inject"
    @AppStorage("dockMotionType") private var dockMotionType: String = "bob"
    @AppStorage("dockDuration") private var dockDuration: Double = 0.9
    @AppStorage("dockAmplitude") private var dockAmplitude: Double = 8.0
    @AppStorage("sptmUnslid") private var sptmUnslid = false
    private static var keepAlivePlayer: AVAudioPlayer?
    private static var keepAliveObservers: [NSObjectProtocol] = []

    private static func demoLog(_ text: String) {
        DemoLogLine(text)
    }

    private static var injectionBackgroundTask: UIBackgroundTaskIdentifier = .invalid

    private static func endInjectionBackgroundTask() {
        if injectionBackgroundTask != .invalid {
            UIApplication.shared.endBackgroundTask(injectionBackgroundTask)
            injectionBackgroundTask = .invalid
        }
    }

    private static func beginInjectionBackgroundTask() {
        endInjectionBackgroundTask()
        injectionBackgroundTask = UIApplication.shared.beginBackgroundTask(
            withName: "TikTok injection") {
            demoLog("BACKGROUND expired")
            injectionBackgroundTask = .invalid
            restartKeepAliveAudio(reason: "bg-expired")
            beginInjectionBackgroundTask()
        }
        demoLog("BACKGROUND task=\(injectionBackgroundTask.rawValue)")
    }

    private static func restartKeepAliveAudio(reason: String) {
        demoLog("KEEPALIVE restart reason=\(reason)")
        try? AVAudioSession.sharedInstance().setActive(true)
        keepAlivePlayer?.play()
    }

    private static func rearmKeepAliveAudio(reason: String) {
        guard let player = keepAlivePlayer, !player.isPlaying else { return }
        do {
            try AVAudioSession.sharedInstance().setActive(true)
        } catch {
            demoLog("KEEPALIVE rearm reason=\(reason) setActive-failed \(error.localizedDescription)")
            return
        }
        let ok = player.play()
        demoLog("KEEPALIVE rearm reason=\(reason) played=\(ok)")
    }

    private static var heartbeatTimer: DispatchSourceTimer?
    private static var audioWatchdogTimer: DispatchSourceTimer?
    private static var runStartedAt: Date?

    // Heartbeat proves the process is still executing (not suspended/killed)
    // while the injection runs in the background; the audio watchdog keeps
    // the background-audio session alive if TikTok interrupts our playback.
    private static func startRunTimers() {
        runStartedAt = Date()
        if heartbeatTimer == nil {
            let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
            timer.schedule(deadline: .now() + 3.0, repeating: 3.0)
            timer.setEventHandler {
                let elapsed = runStartedAt.map { Int(Date().timeIntervalSince($0)) } ?? -1
                let playing = keepAlivePlayer?.isPlaying ?? false
                var usage = rusage()
                getrusage(RUSAGE_SELF, &usage)
                let cpu = Double(usage.ru_utime.tv_sec) + Double(usage.ru_utime.tv_usec) / 1e6
                    + Double(usage.ru_stime.tv_sec) + Double(usage.ru_stime.tv_usec) / 1e6
                demoLog(String(format: "HEARTBEAT t=%d playing=%d cpu=%.1fs", elapsed, playing ? 1 : 0, cpu))
            }
            heartbeatTimer = timer
            timer.resume()
        }
        if audioWatchdogTimer == nil {
            let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
            timer.schedule(deadline: .now() + 1.0, repeating: 1.0)
            timer.setEventHandler {
                DispatchQueue.main.async {
                    guard keepAlivePlayer != nil else { return }
                    if keepAlivePlayer?.isPlaying != true {
                        rearmKeepAliveAudio(reason: "watchdog")
                    }
                }
            }
            audioWatchdogTimer = timer
            timer.resume()
        }
    }

    private static func stopRunTimers() {
        heartbeatTimer?.cancel()
        heartbeatTimer = nil
        audioWatchdogTimer?.cancel()
        audioWatchdogTimer = nil
    }

    private var title: String {
        switch phase {
        case .idle: return "do it"
        case .failed: return "failed — reboot and try again"
        case .kaslr: return "defeating kASLR..."
        case .exploit: return "open TikTok now!"
        case .find: return "open TikTok now!"
        case .remote: return "open TikTok now! (1/3)"
        case .remote2: return "open TikTok now! (2/3)"
        case .remote3: return "open TikTok now! (3/3)"
        case .done: return "done!"
        }
    }

    private var isEnabled: Bool {
        phase == .idle || phase == .done || phase == .failed
    }

    private var isBlue: Bool {
        phase == .idle || phase == .done
    }

    var body: some View {
        VStack {
            Spacer()
            Picker("Mode", selection: $runMode) {
                Text("Inject (TikTok overlay)").tag("inject")
                Text("Dock Motion (SpringBoard)").tag("dock")
                Text("SPTM Read").tag("read")
            }
            .pickerStyle(.segmented)
            .padding(.horizontal)
            if runMode == "dock" {
                Picker("Dock motion", selection: $dockMotionType) {
                    Text("Bob (up/down)").tag("bob")
                    Text("Pulse (scale)").tag("pulse")
                    Text("Wobble (rotate)").tag("wobble")
                }
                .pickerStyle(.segmented)
                .padding(.horizontal)
                Slider(value: $dockDuration, in: 0.4...2.0) {
                    Text("Duration \(dockDuration, specifier: "%.1f")s")
                }
                .padding(.horizontal)
                Slider(value: $dockAmplitude, in: 1...14) {
                    Text("Amplitude \(dockAmplitude, specifier: "%.0f")")
                }
                .padding(.horizontal)
            }
            if runMode == "read" {
                Toggle("Also try un-slid H read (may hang)", isOn: $sptmUnslid)
                    .padding(.horizontal)
            }
            Button(action: run) {
                Text(title)
                    .foregroundColor(isBlue ? .blue : .primary)
            }
            .buttonStyle(.plain)
            .disabled(!isEnabled)
            if phase == .idle {
                Text("Tap do it, then open TikTok immediately and keep it open until injection finishes.")
                    .font(.footnote)
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
                    .padding(.top, 12)
            }
            if phase == .failed && !failureDetail.isEmpty {
                Text(failureDetail)
                    .font(.footnote.monospaced())
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
                    .padding(.top, 12)
            }
            Spacer()
        }
        .navigationTitle("Demo")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            if CommandLine.arguments.contains("--auto-run") {
                // Give the first frame a moment to render before starting.
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                    run()
                }
            }
        }
    }

    private func startKeepAliveAudio() {
        Self.demoLog("KEEPALIVE start begin")
        if Self.keepAlivePlayer != nil {
            Self.restartKeepAliveAudio(reason: "already-present")
            return
        }
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default,
                                    options: [.mixWithOthers])
            try session.setActive(true)
            let sampleRate = 44100
            let frames = sampleRate
            let dataSize = frames * 2
            var wav = Data()
            func le16(_ v: UInt16) {
                wav.append(UInt8(v & 0xff))
                wav.append(UInt8((v >> 8) & 0xff))
            }
            func le32(_ v: UInt32) {
                le16(UInt16(v & 0xffff))
                le16(UInt16((v >> 16) & 0xffff))
            }
            wav.append(contentsOf: Array("RIFF".utf8))
            le32(UInt32(36 + dataSize))
            wav.append(contentsOf: Array("WAVE".utf8))
            wav.append(contentsOf: Array("fmt ".utf8))
            le32(16)
            le16(1)
            le16(1)
            le32(UInt32(sampleRate))
            le32(UInt32(sampleRate * 2))
            le16(2)
            le16(16)
            wav.append(contentsOf: Array("data".utf8))
            le32(UInt32(dataSize))
            for i in 0..<frames {
                let phase = Double(i) * 2.0 * Double.pi * 440.0 / Double(sampleRate)
                let sample = Int16(100.0 * sin(phase))
                le16(UInt16(bitPattern: sample))
            }
            let player = try AVAudioPlayer(data: wav,
                                           fileTypeHint: AVFileType.wav.rawValue)
            player.numberOfLoops = -1
            player.volume = 0.02
            player.prepareToPlay()
            let played = player.play()
            Self.keepAlivePlayer = player
            if Self.keepAliveObservers.isEmpty {
                let center = NotificationCenter.default
                Self.keepAliveObservers.append(center.addObserver(
                    forName: UIApplication.didEnterBackgroundNotification,
                    object: nil, queue: .main) { _ in
                        Self.restartKeepAliveAudio(reason: "didEnterBackground")
                    })
                Self.keepAliveObservers.append(center.addObserver(
                    forName: AVAudioSession.interruptionNotification,
                    object: nil, queue: .main) { note in
                        let raw = note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt ?? 0
                        if raw == AVAudioSession.InterruptionType.began.rawValue {
                            Self.demoLog("AUDIO interruption began")
                            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                                Self.rearmKeepAliveAudio(reason: "interruption-began")
                            }
                        } else if raw == AVAudioSession.InterruptionType.ended.rawValue {
                            Self.demoLog("AUDIO interruption ended")
                            Self.restartKeepAliveAudio(reason: "interruption-ended")
                        }
                    })
                Self.keepAliveObservers.append(center.addObserver(
                    forName: UIApplication.willResignActiveNotification,
                    object: nil, queue: .main) { _ in
                        Self.demoLog("APP will-resign-active")
                    })
                Self.keepAliveObservers.append(center.addObserver(
                    forName: UIApplication.didBecomeActiveNotification,
                    object: nil, queue: .main) { _ in
                        Self.demoLog("APP did-become-active")
                    })
                Self.keepAliveObservers.append(center.addObserver(
                    forName: UIApplication.willEnterForegroundNotification,
                    object: nil, queue: .main) { _ in
                        Self.demoLog("APP will-enter-foreground")
                    })
                Self.keepAliveObservers.append(center.addObserver(
                    forName: AVAudioSession.routeChangeNotification,
                    object: nil, queue: .main) { _ in
                        Self.restartKeepAliveAudio(reason: "route-change")
                    })
            }
            Self.demoLog("KEEPALIVE started played=\(played) volume=\(player.volume) duration=\(player.duration)")
            NSLog("[Demo] keepalive audio started played=%d", played)
        } catch {
            Self.demoLog("KEEPALIVE failed error=\(error.localizedDescription)")
            NSLog("[Demo] keepalive audio failed: %@", error.localizedDescription)
        }
    }

    private func stopKeepAliveAudio() {
        Self.stopRunTimers()
        Self.keepAlivePlayer?.stop()
        Self.keepAlivePlayer = nil
        for observer in Self.keepAliveObservers {
            NotificationCenter.default.removeObserver(observer)
        }
        Self.keepAliveObservers.removeAll()
        try? AVAudioSession.sharedInstance().setActive(false,
            options: [.notifyOthersOnDeactivation])
        Self.demoLog("KEEPALIVE stopped")
    }

    private func run() {
        guard isEnabled else { return }
        phase = .kaslr
        // Keep Demo alive while it runs in the background after the user
        // switches to TikTok; the injection work completes there.
        startKeepAliveAudio()
        Self.startRunTimers()
        Self.beginInjectionBackgroundTask()
        // Long exploit phases: keep the display from sleeping mid-run.
        UIApplication.shared.isIdleTimerDisabled = true
        RemoteCallRun { newPhase in
            DispatchQueue.main.async {
                if let mapped = Phase(rawValue: Int(newPhase.rawValue)) {
                    phase = mapped
                    if mapped == .failed {
                        failureDetail = Self.readFailureDetail()
                        UIApplication.shared.isIdleTimerDisabled = false
                        stopKeepAliveAudio()
                        Self.endInjectionBackgroundTask()
                    } else if mapped == .done {
                        stopKeepAliveAudio()
                        Self.endInjectionBackgroundTask()
                    }
                }
            }
        }
    }

    private static func readFailureDetail() -> String {
        guard let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            return ""
        }
        let path = docs.appendingPathComponent("Demo.log")
        guard let text = try? String(contentsOf: path, encoding: .utf8) else {
            return "Demo.log not found"
        }
        let lines = text.split(whereSeparator: \.isNewline)
            .map { String($0).trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        return lines.last ?? "Demo.log is empty"
    }
}
