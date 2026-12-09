fn main() -> anyhow::Result<()> {
    // Disable Transparent Huge Pages for this process before Tokio spawns its
    // worker threads so 2 MiB thread stacks are not inflated into 2 MiB THPs on
    // Linux hosts with `transparent_hugepage=always` (which otherwise adds
    // ~10 MiB of idle AnonHugePages RSS even with jemalloc `thp:never`).
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .global_queue_interval(xrust::mode::current_profile().global_queue_interval)
        .build()?
        .block_on(xrust::run_cli())
}
