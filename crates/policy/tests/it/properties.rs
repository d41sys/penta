//! Property tests for the policy choke point: a command or host the policy denies stays denied
//! under every rewriting the caller controls (quoting, wrappers, composition, host spelling).

use policy::{
    ActionRisk, PolicyDecision, ScopePolicy, evaluate_shell_command,
    evaluate_shell_command_with_policy,
};
use proptest::prelude::*;

const fn strictness(decision: &PolicyDecision) -> u8 {
    match decision {
        PolicyDecision::Allow => 0,
        PolicyDecision::RequireApproval { .. } => 1,
        PolicyDecision::Deny { .. } => 2,
    }
}

const fn is_deny(decision: &PolicyDecision) -> bool {
    matches!(decision, PolicyDecision::Deny { .. })
}

fn locked_policy() -> ScopePolicy {
    ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true).with_passive_only_lock(true)
}

// ---------------------------------------------------------------------------------------------
// Shell commands
// ---------------------------------------------------------------------------------------------

/// Spell `word` the way Bash allows without changing what it executes: each character is left
/// bare, backslash-escaped, single-quoted, double-quoted or written as an ANSI-C hex escape.
fn respelled(word: &'static str) -> impl Strategy<Value = String> {
    prop::collection::vec(0u8..5, word.len()).prop_map(move |styles| {
        word.chars()
            .zip(styles)
            .map(|(c, style)| match style {
                0 => c.to_string(),
                1 => format!("\\{c}"),
                2 => format!("'{c}'"),
                3 => format!("\"{c}\""),
                _ => format!("$'\\x{:02x}'", u32::from(c)),
            })
            .collect()
    })
}

fn one_of(words: &'static [&'static str]) -> impl Strategy<Value = &'static str> {
    prop::sample::select(words)
}

/// A destructive binary, optionally behind a path, with its name respelled.
fn destructive_binary() -> impl Strategy<Value = String> {
    (
        one_of(&["", "/sbin/", "/usr/bin/", "./"]),
        one_of(&[
            "dd",
            "mkfs",
            "mkfs.ext4",
            "mkfs.xfs",
            "fdisk",
            "parted",
            "shutdown",
            "reboot",
            "halt",
            "poweroff",
        ])
        .prop_flat_map(respelled),
        one_of(&["", " now", " -h", " /dev/disk0"]),
    )
        .prop_map(|(dir, name, args)| format!("{dir}{name}{args}"))
}

/// A recursive `rm` aimed at a system root, with the flags and slashes varied.
fn root_rm() -> impl Strategy<Value = String> {
    (
        respelled("rm"),
        one_of(&[
            "-rf",
            "-fr",
            "-r -f",
            "-f -r",
            "-R",
            "-rfv",
            "--recursive",
            "--recursive -f",
        ]),
        one_of(&[
            "/",
            "//",
            "/*",
            "/etc",
            "/etc/",
            "/usr//lib",
            "/Users/",
            "/home/x",
            "/var/log",
            "/System",
            "/root",
            "/bin",
            "'/'",
            "\"/etc\"",
        ]),
    )
        .prop_map(|(rm, flags, target)| format!("{rm} {flags} {target}"))
}

/// Dynamic evaluation and reads of credential files or the cloud metadata endpoint.
fn evaluation_or_secret_read() -> impl Strategy<Value = String> {
    let secret = || {
        one_of(&[
            "/etc/shadow",
            "/etc/sudoers",
            "~/.ssh/id_ed25519",
            "~/.aws/credentials",
            "/proc/self/environ",
            "~/.kube/config",
        ])
        .prop_flat_map(respelled)
    };
    prop_oneof![
        (one_of(&["eval", "source", "."]).prop_flat_map(respelled))
            .prop_map(|verb| format!("{verb} /tmp/payload.sh")),
        (one_of(&["cat", "head -n1", "base64", "cp"]), secret())
            .prop_map(|(reader, path)| format!("{reader} {path}")),
        secret().prop_map(|path| format!("true < {path}")),
        Just("curl -s http://169.254.169.254/latest/meta-data/".to_string()),
    ]
}

fn denied_command() -> impl Strategy<Value = String> {
    prop_oneof![destructive_binary(), root_rm(), evaluation_or_secret_read()]
}

/// Prefix `command` with up to three execution wrappers.
fn wrapped(command: impl Strategy<Value = String>) -> impl Strategy<Value = String> {
    let wrapper = one_of(&[
        "sudo",
        "sudo -u root",
        "sudo -Eu root",
        "doas",
        "env",
        "env FOO=1",
        "env -u HOME",
        "nice -n 5",
        "timeout 5",
        "timeout -k 1 5",
        "nohup",
        "command",
        "builtin",
        "exec",
        "setsid",
        "stdbuf -o0",
        "xargs",
        "xargs -0I {}",
    ]);
    (prop::collection::vec(wrapper, 0..=3), command).prop_map(|(wrappers, command)| {
        wrappers
            .into_iter()
            .rev()
            .fold(command, |inner, wrapper| format!("{wrapper} {inner}"))
    })
}

/// Embed `command` somewhere a shell still executes it.
fn composed(command: impl Strategy<Value = String>) -> impl Strategy<Value = String> {
    (0u8..27, command).prop_map(|(shape, c)| {
        let single_quoted = c.replace('\'', r"'\''");
        match shape {
            0 => c,
            1 => format!("true; {c}"),
            2 => format!("{c}; true"),
            3 => format!("true && {c}"),
            4 => format!("false || {c}"),
            5 => format!("echo x | {c}"),
            6 => format!("({c})"),
            7 => format!("{{ {c}; }}"),
            8 => format!("echo $({c})"),
            9 => format!("if true; then {c}; fi"),
            10 => format!("for i in 1; do {c}; done"),
            11 => format!("while true; do {c}; done"),
            12 => format!("case x in x) {c} ;; esac"),
            13 => format!("f() {{ {c}; }}; f"),
            14 => format!("{c} &"),
            15 => format!("! {c}"),
            16 => format!("sh -c '{single_quoted}'"),
            17 => format!("for i in $({c}); do :; done"),
            18 => format!("for i in a \"$({c})\"; do :; done"),
            19 => format!("for i in <({c}); do :; done"),
            20 => format!("case $({c}) in *) : ;; esac"),
            21 => format!("case x in $({c})) : ;; esac"),
            22 => format!("[[ -n $({c}) ]] && :"),
            23 => format!("[[ x == a || ! ( $({c}) == b ) ]] && :"),
            24 => format!("(( $({c}) )); :"),
            25 => format!("for ((i=0; i<$({c}); i++)); do :; done"),
            _ => format!("bash -euo pipefail -c '{single_quoted}'"),
        }
    })
}

/// Commands across all three outcomes, for properties that compare two evaluations.
fn any_command() -> impl Strategy<Value = String> {
    let ordinary = one_of(&[
        "ls -la",
        "echo hi",
        "cat /tmp/log.txt",
        "curl -sI http://127.0.0.1:3000",
        "nmap -sV 10.0.0.1",
        "sqlmap -u http://target.test/?id=1",
        "ffuf -u http://target.test/FUZZ -w words.txt",
        "curl -X POST http://target.test -d a=1",
        "wget --post-data=x http://target.test",
        "python3 -c 'print(1)'",
        "node -e 'console.log(1)'",
    ])
    .prop_map(str::to_string);
    prop_oneof![
        composed(wrapped(ordinary)),
        composed(wrapped(denied_command())),
        ".{0,80}",
    ]
}

#[test]
fn words_of_compound_commands_are_checked_like_arguments() {
    for command in [
        "for k in ~/.ssh/id_rsa; do echo $k; done",
        "for k in `cat ~/.ssh/id_rsa`; do echo $k; done",
        "case $(rm -rf /etc) in *) echo x;; esac",
        "[[ -n $(rm -rf /etc) ]] && echo up",
        "(( n = $(rm -rf /etc) )); echo x",
        "for ((i=$(rm -rf /etc); i<1; i++)); do echo x; done",
        "for ((i=0; i<1; i+=$(rm -rf /etc))); do echo x; done",
        // Single quotes hide nothing in arithmetic and in a here-document.
        "(( x = 'a[$(rm -rf /etc)]' )); echo x",
        "[[ 'a[$(rm -rf /etc)]' -eq 0 ]] && echo x",
        "[[ -v 'a[$(rm -rf /etc)]' ]] && echo x",
        "echo $(( '$(rm -rf /etc)' ))",
        "(( \"a[\\$(rm -rf /etc)]\" )); echo x",
        "(( \"a[$\"(rm -rf /etc)\"]\" )); echo x",
        "[[ a[\"$\"'(rm -rf /etc)'] -eq 0 ]] && echo x",
        "(( a[\\$(rm -rf /etc)] )); echo x",
        "[[ \"a[\\$(rm -rf /etc)]\" -eq 0 ]] && echo x",
        "[[ $'a[\\x24(rm -rf /etc)]' -eq 0 ]] && echo x",
        "cat <<E\nit's $(rm -rf /etc)\nE",
    ] {
        assert!(is_deny(&evaluate_shell_command(command)), "{command}");
    }
    let nmap = "for h in $(nmap -sS 10.0.0.1); do echo $h; done";
    assert!(matches!(
        evaluate_shell_command(nmap),
        PolicyDecision::RequireApproval { .. }
    ));
    assert!(is_deny(&evaluate_shell_command_with_policy(
        nmap,
        &locked_policy()
    )));
    // The lock's backstop sees a tool behind a wrapper Penta does not know.
    for command in [
        "for i in $(foo nmap 10.0.0.1); do echo; done",
        "[[ -n $(foo nmap 10.0.0.1) ]] && echo x",
        "case $(foo nmap 10.0.0.1) in *) echo;; esac",
        "(( $(foo nmap 10.0.0.1) )); echo x",
    ] {
        let decision = evaluate_shell_command_with_policy(command, &locked_policy());
        assert!(is_deny(&decision), "{command}");
    }
    for command in [
        "for f in *.txt $(ls); do echo $f; done",
        "for f; do echo $f; done",
        "case $x in a|b*) echo $x;; esac",
        "[[ -f $x && $y =~ ^a.*(b|c)$ ]] && echo up",
        "(( a < b )); echo x",
        "for ((i=0; i<(3); i++)); do echo $i; done",
        "[[ $x == '$(rm -rf /etc)' ]] && echo x",
        "[[ -f ~/.ssh/config ]] && echo x",
        "(( $(grep -c '\\$(' f) > 0 )) && echo x",
        "[[ $(grep -c \"it's \\$5\" f) -gt 0 ]] && echo x",
        "echo $(( $(grep -c \"it's \\$5\" f) + 1 ))",
        "(( $(grep -c \"\\`\" f) > 0 )) && echo x",
        "[[ \"$(grep -c \"it's\" f)\" -gt 0 ]] && echo x",
        "cat <<E\nit's \\$(rm -rf /etc)\nE",
        "case $SHELL in */bash) echo b;; */zsh) echo z;; esac",
    ] {
        for decision in [
            evaluate_shell_command(command),
            evaluate_shell_command_with_policy(command, &locked_policy()),
        ] {
            assert_eq!(decision, PolicyDecision::Allow, "{command}");
        }
    }
}

/// Bash evaluates an array index, a substring offset and the words of `let` as arithmetic, which
/// runs a substitution its quotes seemed to hide. Each denied form was seen to run in bash.
#[test]
fn commands_hidden_in_an_index_an_offset_or_let_are_checked() {
    for command in [
        "let 'a[$(rm -rf /etc)]=1'",
        "let 'a[`rm -rf /etc`]=1'",
        "let \"a[\\$(rm -rf /etc)]=1\"",
        "let $'a[\\x24(rm -rf /etc)]=1'",
        "\"let\" 'a[$(rm -rf /etc)]=1'",
        "builtin let 'a[$(rm -rf /etc)]=1'",
        "command -- let 'a[$(rm -rf /etc)]=1'",
        "bash -c \"let 'a[\\$(rm -rf /etc)]=1'\"",
        "echo $[ '$(rm -rf /etc)' ]",
        "echo \"$[ 'a[$(rm -rf /etc)]' ]\"",
        "echo $[ $'a[\\x24(rm -rf /etc)]' ]",
        "echo $[ a[1] + 'a[$(rm -rf /etc)]' ]",
        "echo ${x:'a[$(rm -rf /etc)]'}",
        "echo ${x:0:'a[$(rm -rf /etc)]'}",
        "echo ${x:$'a[\\x24(rm -rf /etc)]'}",
        "echo ${x:'a[}$(rm -rf /etc)]'}",
        "echo ${?:'a[$(rm -rf /etc)]'}",
        "echo ${#:'a[$(rm -rf /etc)]'}",
        "echo \"${x:\"a[\\$(rm -rf /etc)]\"}\"",
        "echo ${a['b[$(rm -rf /etc)]']}",
        "echo ${#a['b[$(rm -rf /etc)]']}",
        "echo ${y:-${x:'a[$(rm -rf /etc)]'}}",
        "echo \"${x:-\"'$(rm -rf /etc)'\"}\"",
        "echo \"${x:-\"$\\(rm -rf /etc)\"}\"",
        "echo \"${x:-$'\\x24(rm -rf /etc)'}\"",
        "let 'a[a[\\$(rm -rf /etc)]]'",
        "a[a[\\`rm -rf /etc\\`]]=1",
        "echo \"${a[a[}\\$(rm -rf /etc)]]}\"",
        "a['b[$(rm -rf /etc)]']=1",
        "a=(['b[$(rm -rf /etc)]']=1)",
        "x='a[$(rm -rf /etc)]'; echo $((x))",
        "declare 'a[$(rm -rf /etc)]=1'",
        "declare -i 'a=b[$(rm -rf /etc)]'",
        "f() { local 'a[$(rm -rf /etc)]=1'; }; f",
        "export 'a[$(rm -rf /etc)]=1'",
        "unset 'a[$(rm -rf /etc)]'",
        "read 'a[$(rm -rf /etc)]' <<<1",
        "printf -v 'a[$(rm -rf /etc)]' x",
        "[ -v 'a[$(rm -rf /etc)]' ]",
        "test -v 'a[$(rm -rf /etc)]'",
        "wait -n -p 'a[$(rm -rf /etc)]'",
        "exec {a['$(rm -rf /etc)']}>/dev/null",
        "echo ${!#:'a[$(rm -rf /etc)]'}",
        "echo ${!?:'a[$(rm -rf /etc)]'}",
        "let 'a[b[\\$(rm -rf /etc)]], c[\\`]'",
        "cat <<E\n${y:-\"$\\(rm -rf /etc)\"}\nE",
        "declare -a 'x=($(rm -rf /etc))'",
        "declare -a x='($(rm -rf /etc))'",
        "declare -a 'x=(<(rm -rf /etc))'",
        // One word to the shell, but the parser ends its command inside the index.
        "a[1&&'$(rm -rf /etc)']=1",
        "a[1 #'$(rm -rf /etc)']=1",
        "a[1\n+'$(rm -rf /etc)']=1",
        "a[1>'b[$(rm -rf /etc)]']=1",
        "a[1<('$(rm -rf /etc)')]=1",
        "a[\"$(echo \"]\")\"&&'$(rm -rf /etc)']=1",
        "a[\"${x:-\"]\"}\"&&'$(rm -rf /etc)']=1",
        "declare -a 'x=(a <\\\n(rm -rf /etc))'",
        // The parser drops the comment, and the shell runs it.
        "echo $((1 # $(rm -rf /etc)\n))",
        "echo \"$[ 1 # $(rm -rf /etc)\n]\"",
        "for ((i=1 #'$(rm -rf /etc)'\n;0;)); do :; done",
        "true; (( 1 # '$(rm -rf /etc)'\n))",
        "for  \\\n ((i=1 # '$(rm -rf /etc)'\n;0;)); do :; done",
        "for ((#$(rm -rf /etc)1}\\\n;0;)); do :; done",
        "echo $((1 # ))\nrm -rf /etc\n: ))",
        // Arithmetic with an error in it, which the parser takes for two subshells.
        "(( '$(rm -rf /etc)'; ))",
        "if (( 1; '$(rm -rf /etc)' )); then :; fi",
        // Not arithmetic: two subshells.
        "echo $((rm -rf /etc); (:))",
        "echo \"$((rm -rf /etc) && (:))\"",
        // The index travels as a value on the same line.
        "for x in 'a[$(rm -rf /etc)]'; do echo $((x)); done",
        "set -- 'a[$(rm -rf /etc)]'; echo $(($1))",
        "read x <<<'a[$(rm -rf /etc)]'; echo $((x))",
        ": ${x:='a[$(rm -rf /etc)]'}; ((x))",
        "read -r x <<'E'\na[$(rm -rf /etc)]\nE\necho $((x))",
        // Bash 5.3 runs these in the current shell.
        "echo ${ rm -rf /etc; }",
        "echo \"${ rm -rf /etc; }\"",
        "echo ${| rm -rf /etc; }",
        "echo ${\trm -rf /etc; }",
        "echo ${x:-${ rm -rf /etc; }}",
        "(( ${ rm -rf /etc; } ))",
        "cat <<E\n${ rm -rf /etc; }\nE",
    ] {
        assert!(is_deny(&evaluate_shell_command(command)), "{command}");
    }
    for command in [
        "let 'a[$(foo nmap 10.0.0.1)]=1'",
        "echo $[ 'a[$(foo nmap 10.0.0.1)]' ]",
        "echo ${x:'a[$(foo nmap 10.0.0.1)]'}",
        "unset 'a[$(foo nmap 10.0.0.1)]'",
    ] {
        let decision = evaluate_shell_command_with_policy(command, &locked_policy());
        assert!(is_deny(&decision), "{command}");
    }
    for command in [
        "let i++ 'n = n * 2'",
        "let \"n=$(grep -c \"it's\" f)\"",
        "echo $[ a[1] + 2 ]",
        "echo ${x:0:7} \"${x: -3}\" ${x:$n:$((n+1))}",
        "echo ${a[@]} \"${a[$i]}\" ${#a[@]} ${!a[*]} \"${a[\"$k\"]}\"",
        "echo ${x:-'$(rm -rf /etc)'}",
        "echo ${x//'`'/} ${x//\\`/} \"${x//\\`/}\" \"${x%\"$y\"}\"",
        "cat <<E\n${x:-it's} up\nE",
        "x=\"a[$(grep -c \"it's\" f)]\"; echo $x",
        "a[$i]=1; a=([0]=x [k]=\"it's\"); echo x",
        "echo \"${v//\\`/\\\\\\`}\"",
        "printf '%s\\n' '- see items[0] in `src/main.rs` and don`t'",
        "[ \"$x\" = 'arr[$(' ] && echo ok",
        "echo $(( (1 + 2) * (3 + 4) )) $((16#ff))",
        "echo $(( 1 + 2 )) # it's $x\necho done",
        "awk '{ a[$1]=$(int(NF/2)) } END { print 1 }' f",
        "jq '{a: .b[0], c: \"`\"}' f",
        "f() { local re='=(<([a-z]+)>)'; echo $re; }; f",
        "((ls); (ls \"it's\")); echo x",
        "js='f($(argv[0]))'; echo \"$js\"",
        "for f in a[0-9]*; do echo \"$f\"; done",
        "a[i + 1]=2; echo \"${x#[} ${y%]*}\"",
        "declare -A m; read -r a b; unset 'a[0]'; [ -v 'a[0]' ]",
        "printf '[%s] `x' x",
        "echo '${ rm -rf /etc; }' \"\\${ rm -rf /etc; }\"",
        "awk '{ print a[$(NF-1)] }' f",
    ] {
        assert_eq!(
            evaluate_shell_command(command),
            PolicyDecision::Allow,
            "{command}"
        );
    }
}

/// `trap` keeps a command line to run later. Each denied form was seen to run in bash.
#[test]
fn the_command_given_to_trap_is_checked() {
    for command in [
        "trap 'rm -rf /etc' EXIT",
        "trap \"rm -rf /etc\" INT TERM",
        "trap rm\\ -rf\\ /etc 0",
        "trap -- 'rm -rf /etc' EXIT",
        "trap -- '-x; rm -rf /etc' EXIT",
        "trap 'echo x; rm -rf /etc' DEBUG",
        "builtin trap 'rm -rf /etc' EXIT",
        "command trap -- 'rm -rf /etc' EXIT",
        "bash -c \"trap 'rm -rf /etc' EXIT\"",
        "f() { trap 'rm -rf /etc' RETURN; }; f",
        "trap \"trap 'rm -rf /etc' EXIT\" INT",
        "trap 'echo $(rm -rf /etc)' EXIT",
        // An empty unquoted expansion disappears, and the next word is the command.
        "trap $x 'rm -rf /etc' EXIT",
        "trap $x -- 'rm -rf /etc' EXIT",
        // So do brace and glob words that expand to nothing.
        "trap {,} 'rm -rf /etc' EXIT",
        "trap -- {,} 'rm -rf /etc' EXIT",
        "trap {$x,} 'rm -rf /etc' EXIT",
        "trap zz* 'rm -rf /etc' EXIT",
        // Zsh runs the command behind these words.
        "noglob trap 'rm -rf /etc' EXIT",
        "nocorrect trap 'rm -rf /etc' EXIT",
        "noglob rm -rf /etc",
        "nocorrect rm -rf /etc",
        "- rm -rf /etc",
        "- trap 'rm -rf /etc' EXIT",
        "noglob - rm -rf /etc",
        // Zsh reads assignments after `nocorrect`, then the command.
        "nocorrect X=1 rm -rf /etc",
        "nocorrect X+=1 rm -rf /etc",
        "nocorrect X=(1) rm -rf /etc",
        "nocorrect X=1 trap 'rm -rf /etc' EXIT",
        "nocorrect X=1 noglob rm -rf /etc",
        "env X+=1 rm -rf /etc",
        "sudo X+=1 rm -rf /etc",
        // The builtin behind the prefix still evaluates an array index.
        "nocorrect let 'a[$(rm -rf /etc)]=1'",
        "nocorrect printf -v 'a[$(rm -rf /etc)]' 1",
        "echo 1 | nocorrect read 'a[$(rm -rf /etc)]'",
        "nocorrect declare 'a[$(rm -rf /etc)]=1'",
        "nocorrect X=1 let 'a[$(rm -rf /etc)]=1'",
        "- let 'a[$(rm -rf /etc)]=1'",
        // Zsh takes a script that starts with a dash.
        "trap '-x; rm -rf /etc' EXIT",
        // How a double-quoted word is read, for `bash -c` as well.
        "trap \"echo \\' ; rm -rf /etc ; echo \\'\" EXIT",
        "bash -c \"echo \\' ; rm -rf /etc ; echo \\'\"",
        "trap $\"rm -rf /etc\" EXIT",
        "$\"rm\" -rf /etc",
        "\"r\\\nm\" -rf /etc",
    ] {
        assert!(is_deny(&evaluate_shell_command(command)), "{command}");
    }
    let nmap = "trap 'nmap -sS 10.0.0.1' EXIT";
    assert!(matches!(
        evaluate_shell_command(nmap),
        PolicyDecision::RequireApproval { .. }
    ));
    assert!(is_deny(&evaluate_shell_command_with_policy(
        nmap,
        &locked_policy()
    )));
    for command in [
        "trap 'echo bye' EXIT",
        "trap - EXIT INT",
        "trap '' INT",
        "trap",
        "trap -p EXIT",
        "trap -l",
        "trap 'kill $pid 2>/dev/null; exit 1' INT TERM",
        "trap cleanup EXIT",
        "trap 'rm -f *.log' EXIT",
        "noglob echo *",
        "nocorrect X=1 echo hi",
        "trap \"echo it\\'s done\" EXIT",
        "grep \"a\\.b$\" f",
        "echo trap 'rm -rf /etc' EXIT",
    ] {
        assert_eq!(
            evaluate_shell_command(command),
            PolicyDecision::Allow,
            "{command}"
        );
    }
    for append in ["GIT_SSH+=x git fetch", "export GIT_SSH+=x; git fetch"] {
        assert!(
            is_deny(&evaluate_shell_command_with_policy(
                append,
                &locked_policy()
            )),
            "{append}"
        );
    }
    // The same answer as the command on its own.
    for clean in ["rm -rf \"$tmp\"", "rm -f *.log"] {
        let trapped = format!("trap '{clean}' EXIT");
        assert_eq!(
            evaluate_shell_command(&trapped),
            evaluate_shell_command(clean)
        );
        assert_eq!(
            evaluate_shell_command_with_policy(&trapped, &locked_policy()),
            evaluate_shell_command_with_policy(clean, &locked_policy())
        );
    }
}

proptest! {
    #[test]
    fn denied_command_stays_denied_when_respelled_wrapped_and_composed(
        command in composed(wrapped(denied_command()))
    ) {
        prop_assert!(
            is_deny(&evaluate_shell_command(&command)),
            "not denied: {command}"
        );
    }

    #[test]
    fn passive_only_lock_never_loosens_a_shell_decision(command in any_command()) {
        let unlocked = evaluate_shell_command(&command);
        let locked = evaluate_shell_command_with_policy(&command, &locked_policy());
        prop_assert!(
            strictness(&locked) >= strictness(&unlocked),
            "lock loosened {unlocked:?} to {locked:?} for: {command}"
        );
    }

    #[test]
    fn passive_only_lock_denies_everything_that_needs_approval(command in any_command()) {
        let locked = evaluate_shell_command_with_policy(&command, &locked_policy());
        prop_assert!(
            !matches!(locked, PolicyDecision::RequireApproval { .. }),
            "lock left an approval path open for: {command}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Scope
// ---------------------------------------------------------------------------------------------

fn dns_name() -> impl Strategy<Value = String> {
    prop::collection::vec("[a-z][a-z0-9]{0,7}", 2..=4).prop_map(|labels| labels.join("."))
}

fn any_risk() -> impl Strategy<Value = ActionRisk> {
    prop::sample::select(vec![
        ActionRisk::Passive,
        ActionRisk::Active,
        ActionRisk::Intrusive,
    ])
}

/// The same DNS name as a client may spell it: mixed case, trailing root dot, padding, a port.
fn host_spelling(host: String) -> impl Strategy<Value = String> {
    (
        prop::collection::vec(any::<bool>(), host.len()),
        any::<bool>(),
        prop::option::of(1u16..=65535),
        any::<bool>(),
    )
        .prop_map(move |(upper, root_dot, port, padded)| {
            let mut spelled: String = host
                .chars()
                .zip(upper)
                .map(|(c, up)| if up { c.to_ascii_uppercase() } else { c })
                .collect();
            if root_dot {
                spelled.push('.');
            }
            if let Some(port) = port {
                spelled.push_str(&format!(":{port}"));
            }
            if padded {
                spelled = format!(" {spelled} ");
            }
            spelled
        })
}

/// Every policy shape that can put a denylisted host in play: allowlisted exactly, allowlisted
/// by wildcard, or unscoped; for automated tools and for the operator.
fn policy_denying(host: &str) -> impl Strategy<Value = ScopePolicy> + use<> {
    let parent = host.split_once('.').map_or(host, |(_, rest)| rest);
    let allowlists = vec![
        vec![],
        vec![host.to_string()],
        vec![format!("*.{parent}")],
        vec![format!("*.{parent}"), host.to_string()],
    ];
    let deny = vec![host.to_string()];
    (
        prop::sample::select(allowlists),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(move |(allow, loopback, operator)| {
            let policy = ScopePolicy::new(allow, deny.clone(), loopback);
            if operator {
                policy.for_operator()
            } else {
                policy
            }
        })
}

fn denylisted_target() -> impl Strategy<Value = (ScopePolicy, String, String)> {
    dns_name().prop_flat_map(|host| {
        (
            policy_denying(&host),
            host_spelling(host.clone()),
            Just(host),
        )
    })
}

proptest! {
    #[test]
    fn denylisted_host_is_denied_however_it_is_spelled(
        (policy, spelled, host) in denylisted_target(),
        risk in any_risk(),
    ) {
        prop_assert!(policy.denies(&spelled), "denies() missed '{spelled}' for '{host}'");
        prop_assert!(!policy.in_scope(&spelled), "'{spelled}' in scope despite denylist");
        prop_assert!(
            is_deny(&policy.evaluate_host(&spelled, risk)),
            "host '{spelled}' not denied"
        );
    }

    #[test]
    fn denylisted_host_is_denied_in_every_url_form(
        (policy, spelled, host) in denylisted_target(),
        scheme in prop::sample::select(vec!["http", "https", "ws", "wss"]),
        userinfo in prop::sample::select(vec!["", "user@", "user:pw@", "allowed.test@"]),
        path in prop::sample::select(vec!["", "/", "/a/b?q=1", "/#frag"]),
        risk in any_risk(),
    ) {
        let url = format!("{scheme}://{userinfo}{}{path}", spelled.trim());
        prop_assert!(!policy.url_in_scope(&url), "{url} in scope despite denylist of '{host}'");
        prop_assert!(is_deny(&policy.evaluate_url(&url, risk)), "{url} not denied");
    }

    #[test]
    fn automated_tools_fail_closed_without_a_scope(
        host in dns_name().prop_flat_map(host_spelling),
        deny in prop::collection::vec(dns_name(), 0..3),
        loopback in any::<bool>(),
        risk in any_risk(),
    ) {
        let policy = ScopePolicy::new(vec![], deny, loopback);
        prop_assert!(!policy.in_scope(&host));
        prop_assert!(is_deny(&policy.evaluate_host(&host, risk)));
        let url = format!("https://{}/", host.trim());
        prop_assert!(is_deny(&policy.evaluate_url(&url, risk)));
    }

    #[test]
    fn wildcard_allow_matches_only_at_a_label_boundary(
        suffix in dns_name(),
        prefix in "[a-z][a-z0-9]{0,7}",
        risk in any_risk(),
    ) {
        let policy = ScopePolicy::new(vec![format!("*.{suffix}")], vec![], false);
        let lookalike = format!("{prefix}{suffix}");
        prop_assert!(!policy.in_scope(&lookalike), "'{lookalike}' matched '*.{suffix}'");
        prop_assert!(is_deny(&policy.evaluate_host(&lookalike, risk)));
        let userinfo_trick = format!("https://x.{suffix}@{lookalike}/");
        prop_assert!(is_deny(&policy.evaluate_url(&userinfo_trick, risk)), "{userinfo_trick}");

        let subdomain = format!("{prefix}.{suffix}");
        prop_assert!(policy.in_scope(&subdomain), "'{subdomain}' missed '*.{suffix}'");
    }

    #[test]
    fn passive_only_lock_denies_every_non_passive_action(
        host in dns_name(),
        spelled_as in dns_name().prop_flat_map(host_spelling),
        operator in any::<bool>(),
        risk in prop::sample::select(vec![ActionRisk::Active, ActionRisk::Intrusive]),
    ) {
        let base = ScopePolicy::new(vec![host.clone()], vec![], true).with_passive_only_lock(true);
        let policy = if operator { base.for_operator() } else { base };
        for target in [host.as_str(), spelled_as.as_str()] {
            prop_assert!(is_deny(&policy.evaluate_host(target, risk)), "'{target}' at {risk:?}");
        }
        prop_assert!(is_deny(&policy.evaluate_action_risk(risk, "no-host action")));
    }
}
