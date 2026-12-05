import SwiftUI
import UIKit

enum M3Color {
    static let primary = adaptive(light: 0x0B57D0, dark: 0xA8C7FA)
    static let onPrimary = adaptive(light: 0xFFFFFF, dark: 0x062E6F)
    static let primaryContainer = adaptive(light: 0xD3E3FD, dark: 0x0842A0)
    static let onPrimaryContainer = adaptive(light: 0x041E49, dark: 0xD3E3FD)

    static let secondaryContainer = adaptive(light: 0xC2E7FF, dark: 0x004A77)
    static let onSecondaryContainer = adaptive(light: 0x001D35, dark: 0xC2E7FF)

    static let surface = adaptive(light: 0xF8F9FA, dark: 0x111318)
    static let surfaceContainerLow = adaptive(light: 0xF1F3F4, dark: 0x191C20)
    static let surfaceContainer = adaptive(light: 0xEAEFF7, dark: 0x1E2126)
    static let surfaceContainerHigh = adaptive(light: 0xE0E6F0, dark: 0x282B31)

    static let onSurface = adaptive(light: 0x1F1F1F, dark: 0xE3E3E8)
    static let onSurfaceVariant = adaptive(light: 0x444746, dark: 0xC4C7C5)
    static let outline = adaptive(light: 0x747775, dark: 0x8E918F)
    static let outlineVariant = adaptive(light: 0xC4C7C5, dark: 0x444746)

    static let error = adaptive(light: 0xB3261E, dark: 0xF2B8B5)
    static let errorContainer = adaptive(light: 0xF9DEDC, dark: 0x8C1D18)
    static let onErrorContainer = adaptive(light: 0x410E0B, dark: 0xF9DEDC)

    static let success = adaptive(light: 0x146C2E, dark: 0x6DD58C)
    static let successContainer = adaptive(light: 0xC4EED0, dark: 0x0F5223)
    static let onSuccessContainer = adaptive(light: 0x072711, dark: 0xC4EED0)

    static let warning = adaptive(light: 0xB06000, dark: 0xFDD663)
    static let warningContainer = adaptive(light: 0xFEEFC3, dark: 0x5C3300)

    private static func adaptive(light: UInt32, dark: UInt32) -> Color {
        Color(UIColor { traits in
            let hex = traits.userInterfaceStyle == .dark ? dark : light
            let r = CGFloat((hex >> 16) & 0xFF) / 255.0
            let g = CGFloat((hex >> 8) & 0xFF) / 255.0
            let b = CGFloat(hex & 0xFF) / 255.0
            return UIColor(red: r, green: g, blue: b, alpha: 1.0)
        })
    }
}

struct M3Card<Content: View>: View {
    var elevated: Bool = false
    var padding: CGFloat = 16
    @ViewBuilder var content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(elevated ? M3Color.surfaceContainerHigh : M3Color.surfaceContainer)
            .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
    }
}

struct M3FilterChip: View {
    let title: String
    var icon: String? = nil
    let selected: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                if selected {
                    Image(systemName: "checkmark")
                        .font(.system(size: 12, weight: .semibold))
                } else if let icon {
                    Image(systemName: icon)
                        .font(.system(size: 12, weight: .medium))
                }
                Text(title)
                    .font(.system(size: 13, weight: .medium))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(selected ? M3Color.secondaryContainer : Color.clear)
            .foregroundColor(selected ? M3Color.onSecondaryContainer : M3Color.onSurfaceVariant)
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(selected ? Color.clear : M3Color.outlineVariant, lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
        .buttonStyle(.plain)
    }
}

struct M3SectionHeader: View {
    let title: String

    var body: some View {
        Text(title)
            .font(.system(size: 13, weight: .semibold))
            .foregroundColor(M3Color.primary)
            .padding(.horizontal, 4)
            .padding(.top, 8)
    }
}

enum M3Format {
    static func bytes(_ count: Int64) -> String {
        let absVal = Double(max(0, count))
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = absVal
        var idx = 0
        while value >= 1024 && idx < units.count - 1 {
            value /= 1024
            idx += 1
        }
        if idx == 0 {
            return "\(Int(value)) B"
        }
        return String(format: value >= 100 ? "%.0f %@" : "%.1f %@", value, units[idx])
    }

    static func speed(_ bytesPerSec: Double) -> String {
        "\(bytes(Int64(max(0, bytesPerSec))))/s"
    }

    static func duration(_ seconds: Int) -> String {
        let h = seconds / 3600
        let m = (seconds % 3600) / 60
        let s = seconds % 60
        if h > 0 {
            return String(format: "%02d:%02d:%02d", h, m, s)
        }
        return String(format: "%02d:%02d", m, s)
    }

    static func latencyColor(_ ms: Int?) -> Color {
        guard let ms else { return M3Color.onSurfaceVariant }
        if ms < 0 { return M3Color.error }
        if ms < 150 { return M3Color.success }
        if ms < 350 { return M3Color.warning }
        return M3Color.error
    }
}
