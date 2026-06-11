use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::sync_channel;
use std::thread;
use std::time::Instant;
use clap::{Parser, ValueEnum};
use glob::glob;
use anyhow::Result;
use sha2::Digest;

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
    Blake3,
}

impl std::fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            HashAlgorithm::Md5 => "MD5",
            HashAlgorithm::Sha1 => "SHA-1",
            HashAlgorithm::Sha256 => "SHA-256",
            HashAlgorithm::Blake3 => "BLAKE3",
        };
        write!(f, "{}", name)
    }
}

#[derive(Parser, Debug)]
#[command(name = "fchash")]
#[command(author = "Antigravity")]
#[command(version = "1.0")]
#[command(
    about = "File Hash Calculator / 文件哈希计算工具", 
    long_about = "Optimized for HDD and system smoothness / 针对机械硬盘与系统流畅度综合优化"
)]
struct Args {
    /// 待计算的文件或通配符
    #[arg(required = true)]
    inputs: Vec<String>,

    /// 使用的哈希算法
    #[arg(short, long, value_enum, default_value_t = HashAlgorithm::Blake3)]
    algo: HashAlgorithm,

    /// 缓冲区大小(MB
    #[arg(short, long, default_value_t = 4)]
    buf_size: usize,

    /// 线程优先级，low、normal
    #[arg(short, long, default_value = "low")]
    priority: String,

    /// 禁用进度条
    #[arg(long)]
    no_progress: bool,
}

enum HasherState {
    Md5(md5::Context),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Blake3(blake3::Hasher),
}

impl HasherState {
    fn new(algo: HashAlgorithm) -> Self {
        match algo {
            HashAlgorithm::Md5 => HasherState::Md5(md5::Context::new()),
            HashAlgorithm::Sha1 => HasherState::Sha1(sha1::Sha1::new()),
            HashAlgorithm::Sha256 => HasherState::Sha256(sha2::Sha256::new()),
            HashAlgorithm::Blake3 => HasherState::Blake3(blake3::Hasher::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            HasherState::Md5(ctx) => ctx.consume(data),
            HasherState::Sha1(hasher) => {
                use sha1::Digest;
                hasher.update(data);
            }
            HasherState::Sha256(hasher) => {
                use sha2::Digest;
                hasher.update(data);
            }
            HasherState::Blake3(hasher) => {
                hasher.update(data);
            }
        }
    }

    fn finalize(self) -> String {
        match self {
            HasherState::Md5(ctx) => {
                let digest = ctx.compute();
                format!("{:x}", digest)
            }
            HasherState::Sha1(hasher) => {
                use sha1::Digest;
                let result = hasher.finalize();
                format!("{:x}", result)
            }
            HasherState::Sha256(hasher) => {
                use sha2::Digest;
                let result = hasher.finalize();
                format!("{:x}", result)
            }
            HasherState::Blake3(hasher) => {
                let result = hasher.finalize();
                result.to_hex().to_string()
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Lang {
    Zh,
    En,
}

#[derive(Clone, Debug)]
struct Messages {
    lang: Lang,
}

impl Messages {
    fn new(lang: Lang) -> Self {
        Self { lang }
    }

    fn starting_hash(&self, algo: &str, priority: &str) -> String {
        match self.lang {
            Lang::Zh => format!("开始计算哈希 (算法: {}, 优先级: {})", algo, priority),
            Lang::En => format!("Starting hash calculation (Algorithm: {}, Priority: {})", algo, priority),
        }
    }

    fn sequential_mode(&self, buf_size: usize) -> String {
        match self.lang {
            Lang::Zh => format!("顺序读取模式: 已启用 (缓冲区大小: {} MB)", buf_size),
            Lang::En => format!("Sequential Read Mode: Enabled (Optimized for HDD, Buffer Size: {} MB)", buf_size),
        }
    }

    fn processing(&self, name: &str) -> String {
        match self.lang {
            Lang::Zh => format!("正在处理: {}", name),
            Lang::En => format!("Processing: {}", name),
        }
    }

    fn result(&self, hash: &str) -> String {
        match self.lang {
            Lang::Zh => format!("计算结果: {}", hash),
            Lang::En => format!("Result:   {}", hash),
        }
    }

    fn metrics(&self, size_mb: f64, elapsed: f64, speed_mb: f64) -> String {
        match self.lang {
            Lang::Zh => format!("性能指标: 大小: {:.2} MB, 耗时: {:.2} 秒, 速度: {:.2} MB/s", size_mb, elapsed, speed_mb),
            Lang::En => format!("Metrics:  Size: {:.2} MB, Time: {:.2}s, Speed: {:.2} MB/s", size_mb, elapsed, speed_mb),
        }
    }

    fn completed(&self) -> String {
        match self.lang {
            Lang::Zh => "计算完成".to_string(),
            Lang::En => "Calculation Completed!".to_string(),
        }
    }

    fn summary(&self, processed: usize, total: usize, size_mb: f64, elapsed: f64, speed_mb: f64) -> String {
        match self.lang {
            Lang::Zh => format!(
                "数据汇总: 已处理 {}/{} 个文件. 总大小: {:.2} MB. 总耗时: {:.2} 秒. 平均速度: {:.2} MB/s",
                processed, total, size_mb, elapsed, speed_mb
            ),
            Lang::En => format!(
                "Summary:  Processed {}/{} files. Total Size: {:.2} MB. Total Time: {:.2}s. Average Speed: {:.2} MB/s",
                processed, total, size_mb, elapsed, speed_mb
            ),
        }
    }

    fn warn_glob_match(&self, pattern: &str, err: &str) -> String {
        match self.lang {
            Lang::Zh => format!("警告: 匹配模式 '{}' 时出错: {}", pattern, err),
            Lang::En => format!("Warning: error matching pattern '{}': {}", pattern, err),
        }
    }

    fn warn_invalid_glob(&self, pattern: &str, err: &str) -> String {
        match self.lang {
            Lang::Zh => format!("警告: 无效的通配符模式 '{}': {}", pattern, err),
            Lang::En => format!("Warning: invalid glob pattern '{}': {}", pattern, err),
        }
    }

    fn warn_directory(&self, path: &str) -> String {
        match self.lang {
            Lang::Zh => format!("警告: '{}' 是目录，已跳过", path),
            Lang::En => format!("Warning: '{}' is a directory, skipping", path),
        }
    }

    fn warn_not_found(&self, path: &str) -> String {
        match self.lang {
            Lang::Zh => format!("警告: 未找到文件 '{}'，已跳过", path),
            Lang::En => format!("Warning: '{}' file not found, skipping", path),
        }
    }

    fn err_no_files(&self) -> String {
        match self.lang {
            Lang::Zh => "错误: 未指定有效的待处理文件。".to_string(),
            Lang::En => "Error: No valid files specified.".to_string(),
        }
    }

    fn err_buf_size(&self) -> String {
        match self.lang {
            Lang::Zh => "错误: 缓冲区大小必须大于 0 MB".to_string(),
            Lang::En => "Error: Buffer size must be greater than 0 MB".to_string(),
        }
    }

    fn err_open_file(&self, path: &str, err: &str) -> String {
        match self.lang {
            Lang::Zh => format!("无法打开文件 '{}': {}", path, err),
            Lang::En => format!("Failed to open file '{}': {}", path, err),
        }
    }

    fn err_read_file(&self) -> String {
        match self.lang {
            Lang::Zh => "读取文件失败".to_string(),
            Lang::En => "Failed to read file".to_string(),
        }
    }

    fn err_hasher_panic(&self) -> String {
        match self.lang {
            Lang::Zh => "哈希计算线程发生异常 (Panic)".to_string(),
            Lang::En => "Hasher thread panicked".to_string(),
        }
    }
}

fn detect_language() -> Lang {
    // 读取系统locale表示
    if let Some(locale) = sys_locale::get_locale() {
        if locale.to_lowercase().starts_with("zh") {
            return Lang::Zh;
        }
    }
    // 检查 LANG 环境变量
    if let Ok(lang) = std::env::var("LANG") {
        if lang.to_lowercase().starts_with("zh") {
            return Lang::Zh;
        }
    }
    Lang::En
}

fn calculate_hash_pipeline(
    path: &Path,
    algo: HashAlgorithm,
    buf_size_bytes: usize,
    low_priority: bool,
    show_progress: bool,
    msg: &Messages,
) -> Result<(String, f64, u64)> {
    let mut options = OpenOptions::new();
    options.read(true);
    
    // Windows下启用FILE_FLAG_SEQUENTIAL_SCAN优化
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x08000000); 
    }

    let display_path = path.to_string_lossy();
    let mut file = options.open(path)
        .map_err(|e| anyhow::anyhow!(msg.err_open_file(&display_path, &e.to_string())))?;
    
    let metadata = file.metadata()
        .map_err(|e| anyhow::anyhow!(msg.err_open_file(&display_path, &e.to_string())))?;
    let file_size = metadata.len();

    // 计时开始
    let start_time = Instant::now();

    // 通道容量
    // to_hasher：容纳待计算的数据块
    // to_reader：容纳空闲的数据块
    let (to_hasher_tx, to_hasher_rx) = sync_channel::<(Vec<u8>, usize)>(2);
    let (to_reader_tx, to_reader_rx) = sync_channel::<Vec<u8>>(3);

    for _ in 0..3 {
        to_reader_tx.send(vec![0u8; buf_size_bytes]).unwrap();
    }

    // 启动哈希计算线程
    let hasher_handle = {
        thread::spawn(move || -> Result<String> {
            if low_priority {
                #[cfg(windows)]
                {
                    use thread_priority::*;
                    // 设置计算线程的CPU调度优先级为最低
                    let _ = set_current_thread_priority(ThreadPriority::Min);
                }
            }

            let mut hasher_state = HasherState::new(algo);
            while let Ok((buf, bytes_read)) = to_hasher_rx.recv() {
                if bytes_read == 0 {
                    break;
                }
                hasher_state.update(&buf[..bytes_read]);
                // 回收缓冲区
                let _ = to_reader_tx.send(buf);
            }
            Ok(hasher_state.finalize())
        })
    };

    // 主线程作为读取线程
    if low_priority {
        #[cfg(windows)]
        {
            use thread_priority::*;
            // 设置读取线程的CPU调度优先级为最低
            let _ = set_current_thread_priority(ThreadPriority::Min);
        }
    }

    let pb = if show_progress && file_size > 5 * 1024 * 1024 {
        let pb = indicatif::ProgressBar::new(file_size);
        pb.set_style(
            indicatif::ProgressStyle::with_template(
                "[{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({eta}) - {msg}"
            )
            .unwrap()
            .progress_chars("#>-")
        );
        Some(pb)
    } else {
        None
    };

    let mut total_read: u64 = 0;

    loop {
        // 从空闲通道获取缓冲区
        let mut buf = match to_reader_rx.recv() {
            Ok(b) => b,
            Err(_) => break, // Hasher线程由于某种原因退出了
        };

        // 读取文件
        let bytes_read = match file.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                // 读取出错，发送空包终止Hasher线程
                let _ = to_hasher_tx.send((buf, 0));
                return Err(anyhow::anyhow!("{}: {}", msg.err_read_file(), e));
            }
        };

        if bytes_read == 0 {
            // 读取完成，向Hasher发送结束信号
            let _ = to_hasher_tx.send((buf, 0));
            break;
        }

        total_read += bytes_read as u64;
        if let Some(ref pb) = pb {
            pb.set_position(total_read);
        }

        // 发送给计算线程
        if to_hasher_tx.send((buf, bytes_read)).is_err() {
            break; // off
        }
    }

    if let Some(ref pb) = pb {
        let done_msg = match msg.lang {
            Lang::Zh => "已完成",
            Lang::En => "Done",
        };
        pb.finish_with_message(done_msg);
    }

    // 等待Hasher线程结束并获取哈希结果
    let hash_val = hasher_handle
        .join()
        .map_err(|_| anyhow::anyhow!(msg.err_hasher_panic()))??;

    let elapsed = start_time.elapsed().as_secs_f64();
    Ok((hash_val, elapsed, file_size))
}

fn main() -> Result<()> {
    // 自动探测系统语言
    let system_lang = detect_language();
    let msg = Messages::new(system_lang);

    // 解析 CLI 参数
    let args = Args::parse();
    
    let low_priority = args.priority.to_lowercase() == "low";
    let buf_size_bytes = args.buf_size * 1024 * 1024;
    
    if buf_size_bytes == 0 {
        anyhow::bail!(msg.err_buf_size());
    }

    // 解析通配符和输入文件
    let mut files = Vec::new();
    for input in &args.inputs {
        if input.contains('*') || input.contains('?') {
            match glob(input) {
                Ok(paths) => {
                    for path_res in paths {
                        match path_res {
                            Ok(path) => {
                                if path.is_file() {
                                    files.push(path);
                                }
                            }
                            Err(e) => {
                                eprintln!("{}", msg.warn_glob_match(input, &e.to_string()));
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("{}", msg.warn_invalid_glob(input, &e.to_string()));
                }
            }
        } else {
            let path = PathBuf::from(input);
            if path.is_file() {
                files.push(path);
            } else if path.is_dir() {
                eprintln!("{}", msg.warn_directory(input));
            } else {
                eprintln!("{}", msg.warn_not_found(input));
            }
        }
    }

    if files.is_empty() {
        eprintln!("{}", msg.err_no_files());
        std::process::exit(1);
    }

    println!("{}", msg.starting_hash(&args.algo.to_string(), &args.priority));
    println!("{}", msg.sequential_mode(args.buf_size));
    println!("--------------------------------------------------------------------------------");

    let mut total_files_processed = 0;
    let mut total_size_processed = 0u64;
    let total_start_time = Instant::now();

    for file_path in &files {
        let display_name = file_path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_else(|| file_path.to_str().unwrap_or("Unknown"));

        println!("{}", msg.processing(display_name));

        match calculate_hash_pipeline(
            file_path,
            args.algo,
            buf_size_bytes,
            low_priority,
            !args.no_progress,
            &msg,
        ) {
            Ok((hash, elapsed, size)) => {
                let speed_mb = (size as f64 / (1024.0 * 1024.0)) / elapsed.max(0.000001);
                println!("{}", msg.result(&hash));
                println!("{}", msg.metrics(size as f64 / (1024.0 * 1024.0), elapsed, speed_mb));
                println!("--------------------------------------------------------------------------------");
                total_files_processed += 1;
                total_size_processed += size;
            }
            Err(e) => {
                eprintln!("Error processing {:?}: {}", file_path, e);
                println!("--------------------------------------------------------------------------------");
            }
        }
    }

    let total_elapsed = total_start_time.elapsed().as_secs_f64();
    println!("{}", msg.completed());
    println!(
        "{}",
        msg.summary(
            total_files_processed,
            files.len(),
            total_size_processed as f64 / (1024.0 * 1024.0),
            total_elapsed,
            (total_size_processed as f64 / (1024.0 * 1024.0)) / total_elapsed.max(0.000001)
        )
    );

    Ok(())
}
