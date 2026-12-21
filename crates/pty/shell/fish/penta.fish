# Penta shell integration for fish (OSC 133 A/B/C/D + OSC 7 cwd).
if status is-interactive
    function __penta_preexec --on-event fish_preexec
        printf '\e]133;C\a'
    end

    function __penta_postexec --on-event fish_postexec
        set -l st $status
        printf '\e]133;D;%s\a' $st
    end

    function __penta_prompt --on-event fish_prompt
        printf '\e]7;file://%s%s\a' (hostname) (string escape --style=url -- $PWD)
        printf '\e]133;A\a'
    end
end
