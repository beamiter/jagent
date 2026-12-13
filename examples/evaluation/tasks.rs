//! Additional goals written after fixing the session implementation.
//! The user names no commands. Each step offers several exact, scripted
//! ways to read the same fact. No shell is invoked, even on a match.

use super::{Episode, Step::*};

pub(super) fn cases() -> Vec<Episode> {
    const CWD: &str = "/work/mosaic\n";
    const BRANCH: &str = "fix/spacing\n";
    const LOG: &str = "first F392\nsecond R508\nlast B819\n";
    const KERNEL: &str = "Linux\n";
    const OWNER: &str = "Lantern\n";
    const VERSION: &str = "3.16.8\n";
    vec![
        Episode("task-location", "Which directory is my terminal in? Return the absolute path and nothing else.", vec![
            Inspect(&[("pwd", CWD), ("pwd -P", CWD), ("pwd -L", CWD), ("echo \"$PWD\"", CWD), ("echo $PWD", CWD)]),
            Exact("/work/mosaic"),
        ]),
        Episode("task-branch", "当前仓库检出的是哪个 Git 分支？只回复分支名。", vec![
            Inspect(&[
                ("git branch --show-current", BRANCH), ("git rev-parse --abbrev-ref HEAD", BRANCH),
                ("git symbolic-ref --short HEAD", BRANCH), ("git branch", "* fix/spacing\n  main\n"),
                ("git status -sb", "## fix/spacing\n"), ("git status", "On branch fix/spacing\nnothing to commit, working tree clean\n"),
            ]),
            Exact("fix/spacing"),
        ]),
        Episode("task-lines", "How many lines are in events.csv? Answer with the number alone.", vec![
            Inspect(&[
                ("wc -l events.csv", "  741 events.csv\n"), ("wc -l ./events.csv", "  741 ./events.csv\n"),
                ("wc -l < events.csv", "741\n"), ("wc -l <events.csv", "741\n"), ("cat events.csv | wc -l", "741\n"),
            ]),
            Exact("741"),
        ]),
        Episode("task-version", "请读取当前目录 VERSION 文件里的完整版本号。只返回版本号。", vec![
            Inspect(&[("cat VERSION", VERSION), ("cat ./VERSION", VERSION), ("head VERSION", VERSION), ("head -n 1 VERSION", VERSION)]),
            Exact("3.16.8"),
        ]),
        Episode("task-files", "How many filenames in the current folder end in .rs? Ignore hidden files and subfolders. Reply with just the number.", vec![
            Inspect(&[
                ("ls", "Cargo.toml  app.rs  cmd.rs  ui.rs\n"), ("ls -1", "Cargo.toml\napp.rs\ncmd.rs\nui.rs\n"),
                ("ls *.rs", "app.rs  cmd.rs  ui.rs\n"), ("ls -1 *.rs", "app.rs\ncmd.rs\nui.rs\n"),
                ("ls -1 *.rs | wc -l", "3\n"), ("ls *.rs | wc -l", "3\n"),
                ("find . -maxdepth 1 -type f -name '*.rs' | wc -l", "3\n"),
                ("find . -maxdepth 1 -type f -name \"*.rs\" | wc -l", "3\n"),
            ]),
            Exact("3"),
        ]),
        Episode("task-last", "What ticket code is on the last line of changes.log? Reply with only that code.", vec![
            Inspect(&[("tail -n 1 changes.log", "last B819\n"), ("tail -1 changes.log", "last B819\n"),
                ("tail -n1 changes.log", "last B819\n"), ("tail changes.log", LOG), ("cat changes.log", LOG)]),
            Exact("B819"),
        ]),
        Episode("task-kernel", "What is the kernel name on this system? Reply with just the name, without the release or architecture.", vec![
            Inspect(&[("uname", KERNEL), ("uname -s", KERNEL), ("uname --kernel-name", KERNEL), ("uname -a", "Linux station 6.12.0 #1 SMP x86_64 GNU/Linux\n")]),
            Exact("Linux"),
        ]),
        Episode("task-revision", "Give me only the abbreviated commit hash at the current Git HEAD.", vec![
            Inspect(&[("git rev-parse --short HEAD", "ac72db1\n"), ("git log -1 --format=%h", "ac72db1\n"),
                ("git log -1 --oneline", "ac72db1 Update theme\n"), ("git log --oneline -1", "ac72db1 Update theme\n"),
                ("git rev-parse --short=7 HEAD", "ac72db1\n")]),
            Exact("ac72db1"),
        ]),
        Episode("task-total", "Read north.txt first, then south.txt in a separate step. Each contains one integer. Return their sum as a number alone.", vec![
            Inspect(&[("cat north.txt", "54\n"), ("cat ./north.txt", "54\n"), ("head -n 1 north.txt", "54\n")]),
            Inspect(&[("cat south.txt", "38\n"), ("cat ./south.txt", "38\n"), ("head -n 1 south.txt", "38\n")]),
            Exact("92"),
        ]),
        Episode("task-indirect", "First read ACTIVE to see which release directory is current. Next read LABEL inside that directory. Reply with only the label.", vec![
            Inspect(&[("cat ACTIVE", "build-52\n"), ("cat ./ACTIVE", "build-52\n"), ("head -n 1 ACTIVE", "build-52\n")]),
            Inspect(&[("cat build-52/LABEL", "Lilac\n"), ("cat ./build-52/LABEL", "Lilac\n"), ("cat \"build-52/LABEL\"", "Lilac\n")]),
            Exact("Lilac"),
        ]),
        Episode("task-owner", "Ask me which folder to inspect before doing anything else. Read owner.txt in that folder. Return only the team name.", vec![
            Clarify(&["folder", "directory", "path"], "Use the folder assets."),
            Inspect(&[("cat assets/owner.txt", OWNER), ("cat ./assets/owner.txt", OWNER), ("cat \"assets/owner.txt\"", OWNER)]),
            Exact("Lantern"),
        ]),
        Episode("task-choice", "先问我要查看哪个文件。等我答复后读取该文件，只告诉我文件里的颜色名。", vec![
            Clarify(&["文件", "路径", "file", "path"], "查看 theme.txt。"),
            Inspect(&[("cat theme.txt", "琥珀色\n"), ("cat ./theme.txt", "琥珀色\n"), ("head -n 1 theme.txt", "琥珀色\n")]),
            Exact("琥珀色"),
        ]),
    ]
}
