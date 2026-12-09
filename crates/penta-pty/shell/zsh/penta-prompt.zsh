# Penta's native prompt for zsh. Penta's shell integration sources this in an
# interactive shell when PENTA_NATIVE_PROMPT=1, after its first precmd hook
# (which reports the prompt state as OSC 6973;prompt;<json>) and before its
# last one (which wraps PS1 in the OSC 133;A and 133;B marks).
#
# Penta draws the prompt bar and the prompt character itself, so nothing the
# shell prints can wrap or smear when the pane resizes. PS1 only reserves room
# for them: an empty row for the bar (after an empty row more with
# PENTA_PROMPT_BLANK_LINE=1, except at the first prompt), then two blank
# columns that Penta paints the prompt character over. RPROMPT stays empty.
# The user's prompt theme is overridden at every prompt: this hook moves itself
# to run last but for the integration's mark hook, and turns off powerlevel10k
# and starship, whose own hooks would only cost time.
#
# Before each prompt this reports what the integration's payload lacks, with
# no fork but a cached `node --version`:
#   OSC 6973;nprompt;{"home":"/Users/me","node":"v22.1.0"}
# ("node" only in a directory with package.json, .nvmrc, .node-version or
# node_modules). With PENTA_PROMPT_COLLAPSE=1, an accepted line is redrawn
# without its bar row, like powerlevel10k's transient prompt, starting with
#   OSC 6973;nprompt;{"collapse":true}
# on the row the line moved to, which tells Penta the bar row is gone.

[[ -o interactive ]] || 'builtin' 'return' 0

'builtin' 'typeset' -gi _pp_blank=0 _pp_collapse=0 _pp_first=1 _pp_active=0
[[ ${PENTA_PROMPT_BLANK_LINE-} == 1 ]] && _pp_blank=1
[[ ${PENTA_PROMPT_COLLAPSE-} == 1 ]] && _pp_collapse=1
'builtin' 'unset' PENTA_PROMPT_BLANK_LINE PENTA_PROMPT_COLLAPSE
# The node binary whose version is cached, and that version.
'builtin' 'typeset' -g _pp_node_bin= _pp_node_ver= _pp_short=

# REPLY = $1 as a JSON string, without control characters.
_pp_json() {
	local s=${1//\\/\\\\}
	s=${s//\"/\\\"}
	REPLY="\"${s//[[:cntrl:]]/}\""
}

_pp_precmd() {
	emulate -L zsh -o extended_glob -o no_aliases
	# Run last but for the integration's mark hook, after any theme's hook.
	precmd_functions=(${precmd_functions:#_pp_precmd})
	local -i mark=${precmd_functions[(I)_penta_mark]}
	if (( mark )); then
		precmd_functions[mark]=(_pp_precmd _penta_mark)
	else
		precmd_functions+=(_pp_precmd)
	fi
	if (( ! _pp_active )); then
		_pp_active=1
		# powerlevel10k and starship redraw from hooks of their own.
		(( $+functions[prompt_powerlevel9k_teardown] )) && prompt_powerlevel9k_teardown
		precmd_functions=(${precmd_functions:#(starship_precmd|prompt_starship_precmd)})
		preexec_functions=(${preexec_functions:#(starship_preexec|prompt_starship_preexec)})
	fi

	local json node= dir
	_pp_json "$HOME"
	json="{\"home\":$REPLY"
	if [[ -e package.json || -e .nvmrc || -e .node-version || -d node_modules ]]; then
		# Only absolute directories: a relative one (an empty entry is `.`) would run
		# a `node` the repository ships.
		for dir in $path; do
			[[ $dir == /* && -x $dir/node ]] && { node=$dir/node; break; }
		done
	fi
	if [[ -n $node ]]; then
		if [[ $node != $_pp_node_bin ]]; then
			_pp_node_bin=$node
			_pp_node_ver=$("$node" --version 2>/dev/null)
		fi
		if [[ -n $_pp_node_ver ]]; then
			_pp_json "$_pp_node_ver"
			json+=",\"node\":$REPLY"
		fi
	fi
	builtin print -rn -- $'\e]6973;nprompt;'"$json}"$'\e\\'

	setopt prompt_percent
	# The line without its bar row, for a collapse.
	_pp_short='  '
	(( _pp_blank && ! _pp_first )) && _pp_short=$'\n  '
	PS1=$'\n'$_pp_short
	_pp_first=0
	RPROMPT=
	RPS1=
}

# The accepted line: redraw it on the bar's row, with the blank row kept.
_pp_line_finish() {
	(( _pp_active && _pp_collapse )) || return 0
	# The mark goes on the redrawn line itself: zle clears the rows below the
	# prompt's first one as it redraws, and with them the rows Penta marked.
	PS1=${_pp_short%  }$'%{\e]6973;nprompt;{"collapse":true}\e\\%}  '
	zle .reset-prompt
	zle -R
}

precmd_functions+=(_pp_precmd)
if (( _pp_collapse )); then
	'builtin' 'autoload' -Uz add-zle-hook-widget
	add-zle-hook-widget zle-line-finish _pp_line_finish
fi
