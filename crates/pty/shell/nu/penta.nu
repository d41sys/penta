# Penta shell integration for Nushell (OSC 133 A/B/C/D + OSC 7 cwd).
$env.config = ($env.config | upsert hooks {
    pre_prompt: ($env.config.hooks.pre_prompt? | default [] | append {||
        let code = ($env.LAST_EXIT_CODE? | default 0)
        print -n $"\u{1b}]133;D;($code)\u{7}"
        print -n $"\u{1b}]7;file://localhost($env.PWD)\u{7}"
        print -n $"\u{1b}]133;A\u{7}"
    })
    pre_execution: ($env.config.hooks.pre_execution? | default [] | append {||
        print -n $"\u{1b}]133;C\u{7}"
    })
})
