import SwiftUI

struct ServersView: View {
    @EnvironmentObject var vpn: VPNManager

    @State private var searchText = ""
    @State private var selectedSubscriptionId: UUID? = nil
    @State private var showAddSheet = false
    @State private var showSubSheet = false
    @State private var showJSONSheet = false
    @State private var toastMessage: String? = nil

    @State private var newSubName = ""
    @State private var newSubURL = ""
    @State private var newJSONName = ""
    @State private var newJSONBody = ""

    private var filteredProfiles: [ProxyProfile] {
        vpn.profiles.filter { profile in
            let matchesSub = selectedSubscriptionId == nil || profile.subscriptionId == selectedSubscriptionId
            let matchesQuery = searchText.isEmpty
                || profile.name.localizedCaseInsensitiveContains(searchText)
                || profile.server.localizedCaseInsensitiveContains(searchText)
                || profile.transportBadge.localizedCaseInsensitiveContains(searchText)
            return matchesSub && matchesQuery
        }
    }

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    topBar
                    searchBar

                    if let toast = toastMessage {
                        HStack {
                            Text(toast)
                                .font(.system(size: 13, weight: .medium))
                                .foregroundColor(M3Color.onSecondaryContainer)
                            Spacer()
                            Button("OK") { toastMessage = nil }
                                .font(.system(size: 12, weight: .bold))
                                .foregroundColor(M3Color.primary)
                        }
                        .padding(12)
                        .background(M3Color.secondaryContainer)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }

                    if !vpn.subscriptions.isEmpty {
                        subscriptionsBar
                    }

                    if filteredProfiles.isEmpty {
                        emptyState
                    } else {
                        LazyVStack(spacing: 10) {
                            ForEach(filteredProfiles) { profile in
                                serverCard(profile)
                            }
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 96)
            }
            .background(M3Color.surface)

            // Material 3 Extended FAB
            Button {
                showAddSheet = true
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "plus")
                        .font(.system(size: 18, weight: .semibold))
                    Text("Добавить")
                        .font(.system(size: 15, weight: .semibold))
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 16)
                .background(M3Color.primaryContainer)
                .foregroundColor(M3Color.onPrimaryContainer)
                .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                .shadow(color: Color.black.opacity(0.18), radius: 10, y: 4)
            }
            .padding(.trailing, 18)
            .padding(.bottom, 18)
        }
        .confirmationDialog("Добавить конфигурацию", isPresented: $showAddSheet, titleVisibility: .visible) {
            Button("Импорт из буфера обмена (vless / подписка / JSON)") {
                Task {
                    toastMessage = await vpn.importFromClipboard()
                }
            }
            Button("Добавить подписку по URL") {
                showSubSheet = true
            }
            Button("Вставить Xray JSON вручную") {
                showJSONSheet = true
            }
            Button("Отмена", role: .cancel) {}
        }
        .sheet(isPresented: $showSubSheet) {
            addSubscriptionSheet
        }
        .sheet(isPresented: $showJSONSheet) {
            addJSONSheet
        }
    }

    private var topBar: some View {
        HStack {
            Text("Серверы")
                .font(.system(size: 26, weight: .bold))
                .foregroundColor(M3Color.onSurface)
            Spacer()
            Button {
                Task { await vpn.pingAllProfiles() }
            } label: {
                if vpn.isPingingAll {
                    ProgressView().scaleEffect(0.85)
                } else {
                    Image(systemName: "speedometer")
                        .font(.system(size: 18, weight: .medium))
                }
            }
            .padding(10)
            .background(M3Color.surfaceContainer)
            .foregroundColor(M3Color.onSurface)
            .clipShape(Circle())

            if !vpn.subscriptions.isEmpty {
                Button {
                    Task {
                        await vpn.refreshAllSubscriptions()
                        toastMessage = "Подписки обновлены"
                    }
                } label: {
                    if vpn.isUpdatingSubscriptions {
                        ProgressView().scaleEffect(0.85)
                    } else {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 18, weight: .medium))
                    }
                }
                .padding(10)
                .background(M3Color.surfaceContainer)
                .foregroundColor(M3Color.onSurface)
                .clipShape(Circle())
            }
        }
    }

    private var searchBar: some View {
        HStack(spacing: 10) {
            Image(systemName: "magnifyingglass")
                .foregroundColor(M3Color.onSurfaceVariant)
            TextField("Поиск по имени, хосту, протоколу...", text: $searchText)
                .font(.system(size: 15))
                .foregroundColor(M3Color.onSurface)
            if !searchText.isEmpty {
                Button { searchText = "" } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundColor(M3Color.onSurfaceVariant)
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(M3Color.surfaceContainerHigh)
        .clipShape(Capsule())
    }

    private var subscriptionsBar: some View {
        VStack(alignment: .leading, spacing: 8) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    M3FilterChip(title: "Все (\(vpn.profiles.count))", selected: selectedSubscriptionId == nil) {
                        selectedSubscriptionId = nil
                    }
                    ForEach(vpn.subscriptions) { sub in
                        M3FilterChip(
                            title: sub.name,
                            selected: selectedSubscriptionId == sub.id
                        ) {
                            selectedSubscriptionId = sub.id
                        }
                        .contextMenu {
                            Button("Обновить подписку") {
                                Task { toastMessage = await vpn.refreshSubscription(sub) }
                            }
                            Button("Удалить подписку", role: .destructive) {
                                if selectedSubscriptionId == sub.id {
                                    selectedSubscriptionId = nil
                                }
                                vpn.deleteSubscription(sub)
                            }
                        }
                    }
                }
            }

            if let activeSubId = selectedSubscriptionId,
               let sub = vpn.subscriptions.first(where: { $0.id == activeSubId }),
               let total = sub.totalBytes, total > 0 {
                let used = (sub.uploadBytes ?? 0) + (sub.downloadBytes ?? 0)
                let ratio = min(1.0, Double(used) / Double(total))
                M3Card(padding: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Трафик подписки")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundColor(M3Color.onSurfaceVariant)
                            Spacer()
                            Text("\(M3Format.bytes(used)) / \(M3Format.bytes(total))")
                                .font(.system(size: 12, weight: .medium, design: .monospaced))
                                .foregroundColor(M3Color.onSurface)
                        }
                        ProgressView(value: ratio)
                            .tint(M3Color.primary)
                        if let exp = sub.expireTimestamp, exp > 0 {
                            let date = Date(timeIntervalSince1970: TimeInterval(exp))
                            Text("Действует до: \(date.formatted(date: .abbreviated, time: .omitted))")
                                .font(.system(size: 11))
                                .foregroundColor(M3Color.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }

    private func serverCard(_ profile: ProxyProfile) -> some View {
        let isSelected = vpn.selectedProfile?.id == profile.id
        return Button {
            vpn.selectProfile(profile)
        } label: {
            HStack(spacing: 12) {
                RoundedRectangle(cornerRadius: 4)
                    .fill(isSelected ? M3Color.primary : Color.clear)
                    .frame(width: 4, height: 42)

                VStack(alignment: .leading, spacing: 4) {
                    Text(profile.name)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(M3Color.onSurface)
                        .lineLimit(1)
                    HStack(spacing: 6) {
                        Text(profile.transportBadge)
                            .font(.system(size: 11, weight: .semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(isSelected ? M3Color.primaryContainer : M3Color.surfaceContainerHigh)
                            .foregroundColor(isSelected ? M3Color.onPrimaryContainer : M3Color.onSurfaceVariant)
                            .clipShape(Capsule())
                        Text("\(profile.server):\(profile.port)")
                            .font(.system(size: 11))
                            .foregroundColor(M3Color.onSurfaceVariant)
                            .lineLimit(1)
                    }
                }

                Spacer()

                if let ms = profile.latencyMs {
                    Text(ms >= 0 ? "\(ms) ms" : "timeout")
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .foregroundColor(M3Format.latencyColor(ms))
                }
            }
            .padding(.vertical, 12)
            .padding(.horizontal, 12)
            .background(isSelected ? M3Color.secondaryContainer.opacity(0.45) : M3Color.surfaceContainer)
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
        }
        .buttonStyle(.plain)
        .contextMenu {
            Button("Проверить пинг") {
                Task { await vpn.pingProfile(profile) }
            }
            Button("Копировать ссылку / JSON") {
                UIPasteboard.general.string = profile.rawURI
                toastMessage = "Скопировано в буфер"
            }
            Button("Удалить", role: .destructive) {
                vpn.deleteProfile(profile)
            }
        }
    }

    private var emptyState: some View {
        M3Card(padding: 28) {
            VStack(spacing: 12) {
                Image(systemName: "tray")
                    .font(.system(size: 36))
                    .foregroundColor(M3Color.onSurfaceVariant)
                Text("Нет серверов")
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundColor(M3Color.onSurface)
                Text("Нажмите «+ Добавить», чтобы импортировать подписку Remnawave, ссылку vless:// или Xray JSON.")
                    .font(.system(size: 13))
                    .foregroundColor(M3Color.onSurfaceVariant)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity)
        }
    }

    private var addSubscriptionSheet: some View {
        NavigationStack {
            Form {
                Section("Подписка (Remnawave / V2Ray)") {
                    TextField("Название (необязательно)", text: $newSubName)
                    TextField("https://...", text: $newSubURL)
                        .keyboardType(.URL)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                }
            }
            .navigationTitle("Новая подписка")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Отмена") { showSubSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Добавить") {
                        let name = newSubName
                        let url = newSubURL
                        newSubName = ""
                        newSubURL = ""
                        showSubSheet = false
                        Task {
                            toastMessage = await vpn.addSubscription(name: name, urlString: url)
                        }
                    }
                    .disabled(newSubURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }

    private var addJSONSheet: some View {
        NavigationStack {
            Form {
                Section("Название профиля") {
                    TextField("Мой XRUST конфиг", text: $newJSONName)
                }
                Section("Xray / XRUST JSON") {
                    TextEditor(text: $newJSONBody)
                        .font(.system(size: 12, design: .monospaced))
                        .frame(minHeight: 240)
                }
            }
            .navigationTitle("Ручной Xray JSON")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Отмена") { showJSONSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Сохранить") {
                        if let err = vpn.addManualJSON(name: newJSONName, json: newJSONBody) {
                            toastMessage = err
                        } else {
                            toastMessage = "Профиль JSON добавлен"
                            newJSONName = ""
                            newJSONBody = ""
                        }
                        showJSONSheet = false
                    }
                    .disabled(newJSONBody.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}
