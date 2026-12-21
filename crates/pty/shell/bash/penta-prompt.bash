# Penta's native prompt for bash. Penta's shell integration sources this in an
# interactive shell when PENTA_NATIVE_PROMPT=1; it runs PROMPT_COMMAND as
# `_penta_precmd_start; <the user's and this file's>; _penta_precmd_end`, the
# start reporting the prompt state (OSC 6973;prompt;<json>), the end wrapping
# PS1 in the OSC 133;A and 133;B marks.
#
# Penta draws the prompt bar and the prompt character itself, so nothing the
# shell prints can wrap or smear when the pane resizes. PS1 only reserves room
# for them: an empty row for the bar (after an empty row more with
# PENTA_PROMPT_BLANK_LINE=1, except at the first prompt), then two blank
# columns that Penta paints the prompt character over. This hook runs last
# among the user's prompt commands, so it overrides any theme's PS1.
#
# Before each prompt this reports what the integration's payload lacks, with
# no fork but a cached `node --version`:
#   OSC 6973;nprompt;{"home":"/Users/me","node":"v22.1.0"}
# ("node" only in a directory with package.json, .nvmrc, .node-version or
# node_modules). Past prompts don't collapse in bash: readline has no hook
# that runs when a line is accepted, so PENTA_PROMPT_COLLAPSE is ignored.

[[ $- == *i* ]] || return 0

_pp_blank=0
_pp_first=1
[[ ${PENTA_PROMPT_BLANK_LINE-} == 1 ]] && _pp_blank=1
unset PENTA_PROMPT_BLANK_LINE PENTA_PROMPT_COLLAPSE
# The node binary whose version is cached, and that version.
_pp_node_bin=
_pp_node_ver=

# _pp_reply = $1 as a JSON string, without control characters.
_pp_json() {
	local s=${1//\\/\\\\}
	s=${s//\"/\\\"}
	_pp_reply="\"${s//[[:cntrl:]]/}\""
}

_pp_precmd() {
	local json node= dir
	_pp_json "$HOME"
	json="{\"home\":$_pp_reply"
	if [[ -e package.json || -e .nvmrc || -e .node-version || -d node_modules ]]; then
		local IFS=:
		for dir in $PATH; do
			# Only absolute directories: a relative one (an empty entry is `.`) would run
			# a `node` the repository ships.
			[[ $dir == /* && -x $dir/node ]] && { node=$dir/node; break; }
		done
		unset IFS
		if [[ -n $node ]]; then
			if [[ $node != "$_pp_node_bin" ]]; then
				_pp_node_bin=$node
				_pp_node_ver=$("$node" --version 2>/dev/null)
			fi
			if [[ -n $_pp_node_ver ]]; then
				_pp_json "$_pp_node_ver"
				json+=",\"node\":$_pp_reply"
			fi
		fi
	fi
	builtin printf '\e]6973;nprompt;%s}\e\\' "$json"

	PS1=$'\n  '
	((_pp_blank && !_pp_first)) && PS1=$'\n'$PS1
	_pp_first=0
}

if [[ $(declare -p PROMPT_COMMAND 2>/dev/null) == "declare -a"* ]]; then
	PROMPT_COMMAND+=(_pp_precmd)
else
	PROMPT_COMMAND=${PROMPT_COMMAND:+$PROMPT_COMMAND$'\n'}_pp_precmd
fi
