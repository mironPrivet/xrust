import SwiftUI
import UIKit

enum LogFilter: String, CaseIterable, Identifiable {
    case all = "Все"
    case error = "Error"
    case warning = "Warn"
    case info = "Info"
    case debug = "Debug"

    var id: String { rawValue }
}

struct LogsView: View {
    @EnvironmentObject var vpn: VPNManager
    @State private var lines: [String] = []
    @State private var filter: LogFilter = .all
    @State private var searchText: String = ""
    @State private var pausedRefresh: Bool = false
    @State private var copiedToast: Bool = false

    private let timer = Timer.publish(every: 1.5, on: .main, in: .common).autoconnect()

    private var filteredLines: [String] {
        lines.filter { line in
            let lower = line.lowercased()
            let levelOK: Bool
            switch filter {
            case .all: levelOK = true
            case .error: levelOK = lower.contains("[error]") || lower.contains("error") || lower.contains("fail")
            case .warning: levelOK = lower.contains("[warn") || lower.contains("warn")
            case .info: levelOK = lower.contains("[info]") || lower.contains("info")
            case .debug: levelOK = lower.contains("[debug]") || lower.contains("debug")
            }
            let searchOK = searchText.isEmpty || lower.contains(searchText.lowercased())
            return levelOK && searchOK
        }
    }

    var body: some View {
        VStack(spacing: 12) {
            HStack {
                Text("Логи")
                    .font(.system(size: 26, weight: .bold))
                    .foregroundColor(M3Color.onSurface)
                Spacer()
                Button {
                    pausedRefresh.toggle()
                } label: {
                    Image(systemName: pausedRefresh ? "play.fill" : "pause.fill")
                        .font(.system(size: 15))
                        .padding(10)
                        .background(M3Color.surfaceContainer)
                        .foregroundColor(M3Color.onSurface)
                        .clipShape(Circle())
                }
                Button {
                    UIPasteboard.general.string = filteredLines.joined(separator: "\n")
                    copiedToast = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) {
                        copiedToast = false
                    }
                } label: {
                    Image(systemName: "doc.on.doc")
                        .font(.system(size: 15))
                        .padding(10)
                        .background(M3Color.surfaceContainer)
                        .foregroundColor(M3Color.onSurface)
                        .clipShape(Circle())
                }
                ShareLink(item: filteredLines.joined(separator: "\n")) {
                    Image(systemName: "square.and.arrow.up")
                        .font(.system(size: 15))
                        .padding(10)
                        .background(M3Color.surfaceContainer)
                        .foregroundColor(M3Color.onSurface)
                        .clipShape(Circle())
                }
                Button {
                    AppGroup.clearLogs()
                    lines = []
                } label: {
                    Image(systemName: "trash")
                        .font(.system(size: 15))
                        .padding(10)
                        .background(M3Color.errorContainer)
                        .foregroundColor(M3Color.onErrorContainer)
                        .clipShape(Circle())
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)

            if copiedToast {
                Text("Логи скопированы в буфер обмена")
                    .font(.system(size: 12, weight: .medium))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(M3Color.secondaryContainer)
                    .foregroundColor(M3Color.onSecondaryContainer)
                    .clipShape(Capsule())
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(LogFilter.allCases) { f in
                        M3FilterChip(title: f.rawValue, selected: filter == f) {
                            filter = f
                        }
                    }
                }
                .padding(.horizontal, 16)
            }

            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .foregroundColor(M3Color.onSurfaceVariant)
                TextField("Фильтр по тексту...", text: $searchText)
                    .font(.system(size: 14))
                    .foregroundColor(M3Color.onSurface)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(M3Color.surfaceContainerHigh)
            .clipShape(Capsule())
            .padding(.horizontal, 16)

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        if filteredLines.isEmpty {
                            Text("Логи пока пусты. Запустите туннель или выберите уровень Info/Debug в настройках.")
                                .font(.system(size: 13))
                                .foregroundColor(M3Color.onSurfaceVariant)
                                .padding(16)
                        } else {
                            ForEach(Array(filteredLines.enumerated()), id: \.offset) { idx, line in
                                Text(line)
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundColor(lineColor(line))
                                    .textSelection(.enabled)
                                    .id(idx)
                            }
                        }
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .background(M3Color.surfaceContainerLow)
                .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                .padding(.horizontal, 16)
                .padding(.bottom, 12)
                .onChange(of: filteredLines.count) { newCount in
                    if !pausedRefresh && newCount > 0 {
                        proxy.scrollTo(newCount - 1, anchor: .bottom)
                    }
                }
            }
        }
        .background(M3Color.surface)
        .onAppear { reloadLogs() }
        .onReceive(timer) { _ in
            if !pausedRefresh {
                reloadLogs()
            }
        }
    }

    private func reloadLogs() {
        vpn.fetchExtensionLogs()
        var merged = AppGroup.readCombinedLogs(maxLines: 600)
        if !vpn.extensionLogs.isEmpty {
            let existing = Set(merged)
            for line in vpn.extensionLogs where !existing.contains(line) {
                merged.append(line)
            }
        }
        lines = Array(merged.suffix(600))
    }

    private func lineColor(_ line: String) -> Color {
        let lower = line.lowercased()
        if lower.contains("[error]") || lower.contains("failed") {
            return M3Color.error
        }
        if lower.contains("[warn") {
            return M3Color.warning
        }
        if lower.contains("[tunnel]") {
            return M3Color.primary
        }
        return M3Color.onSurface
    }
}
