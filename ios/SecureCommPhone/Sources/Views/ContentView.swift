import SwiftUI

struct ContentView: View {
    @EnvironmentObject var c: CallController

    var body: some View {
        HomeView()
            .fullScreenCover(isPresented: Binding(get: { !c.state.isIdle }, set: { _ in })) {
                CallScreen().environmentObject(c)
            }
    }
}

struct HomeView: View {
    @EnvironmentObject var c: CallController

    var body: some View {
        NavigationStack {
            Form {
                Section("This device") {
                    TextField("Device name", text: $c.deviceName)
                    Toggle("Visible to peers", isOn: $c.visible)
                    LabeledContent("Address", value: "\(c.localIP):\(c.controlPort)")
                        .font(.footnote)
                }
                Section("Encryption") {
                    Picker("Cipher", selection: $c.cipher) {
                        ForEach(CipherChoice.allCases) { Text($0.rawValue).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    SecureField("Passphrase (empty = strong random key)", text: $c.passphrase)
                    Text(c.passphrase.isEmpty
                         ? "Strong random session key."
                         : "Weak key derived from the passphrase (brute-forceable by design).")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                Section("Nearby peers") {
                    if c.peers.isEmpty {
                        Text("No peers discovered. Multicast needs a special entitlement on a physical device; use Connect by IP below.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                    ForEach(c.peers) { p in
                        Button { c.call(peer: p) } label: {
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(p.name)
                                    Text("\(p.ip):\(p.port)").font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Image(systemName: "phone.fill")
                            }
                        }
                    }
                }
                Section("Connect by IP") {
                    TextField("IP address or host", text: $c.manualIP)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .keyboardType(.numbersAndPunctuation)
                    TextField("Control port", text: $c.manualPort).keyboardType(.numberPad)
                    Button { c.callManual() } label: { Label("Call", systemImage: "phone.arrow.up.right") }
                }
                Section("Activity") {
                    if c.log.isEmpty { Text("Nothing yet.").foregroundStyle(.secondary) }
                    ForEach(c.log.reversed().prefix(60)) { l in
                        Text("\(l.time.formatted(date: .omitted, time: .standard))  \(l.text)")
                            .font(.system(.caption, design: .monospaced))
                    }
                }
            }
            .navigationTitle("SecureComm")
        }
    }
}

struct CallScreen: View {
    @EnvironmentObject var c: CallController

    var body: some View {
        VStack(spacing: 24) {
            Spacer()
            switch c.state {
            case .idle:
                EmptyView()
            case .dialing(let who):
                status("Calling \(who)...", "phone.arrow.up.right")
                hangup("Cancel")
            case .negotiating(let who):
                status("Securing call with \(who)...", "lock.rotation")
                ProgressView()
                hangup("Cancel")
            case .ringing(let inc):
                status("Incoming call", "phone.arrow.down.left")
                Text(inc.peerName).font(.title)
                Text(inc.peerIP).font(.footnote).foregroundStyle(.secondary)
                HStack(spacing: 40) {
                    Button { c.decline(inc) } label: { circle("phone.down.fill", .red) }
                    Button { c.accept(inc) } label: { circle("phone.fill", .green) }
                }
            case .active(let info):
                InCallView(info: info)
            }
            Spacer()
            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(c.log.suffix(6)) { Text($0.text).font(.system(.caption2, design: .monospaced)) }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }.frame(maxHeight: 90).padding(.horizontal)
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemBackground))
    }

    private func status(_ t: String, _ icon: String) -> some View {
        VStack(spacing: 12) {
            Image(systemName: icon).font(.system(size: 48))
            Text(t).font(.title3)
        }
    }
    private func hangup(_ label: String) -> some View {
        Button(role: .destructive) { c.hangUp() } label: { Label(label, systemImage: "phone.down.fill") }
            .buttonStyle(.borderedProminent).tint(.red)
    }
    private func circle(_ icon: String, _ color: Color) -> some View {
        Image(systemName: icon).font(.title).foregroundStyle(.white)
            .frame(width: 72, height: 72).background(color, in: Circle())
    }
}

struct InCallView: View {
    @EnvironmentObject var c: CallController
    let info: CallInfo

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.shield.fill").font(.system(size: 54)).foregroundStyle(.green)
            Text(info.peerName).font(.title)
            Text("\(info.algo == .aes ? "AES-128" : "DES")-CTR encrypted").foregroundStyle(.secondary)
            if let strong = info.strongKey {
                Text(strong ? "Strong random key" : "Passphrase-derived (weak) key")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            VStack(spacing: 4) {
                Text("Session ID").font(.caption).foregroundStyle(.secondary)
                Text(info.sessionId).font(.system(.caption2, design: .monospaced))
                    .multilineTextAlignment(.center).textSelection(.enabled)
            }.padding(.horizontal)
            HStack(spacing: 40) {
                Button { c.muted.toggle() } label: {
                    Image(systemName: c.muted ? "mic.slash.fill" : "mic.fill").font(.title).foregroundStyle(.white)
                        .frame(width: 72, height: 72).background(c.muted ? Color.orange : Color.gray, in: Circle())
                }
                Button { c.hangUp() } label: {
                    Image(systemName: "phone.down.fill").font(.title).foregroundStyle(.white)
                        .frame(width: 72, height: 72).background(Color.red, in: Circle())
                }
            }
        }
    }
}
