package gate

import (
	"path"
	"strings"
	"unicode"
)

const maxCmdParseDepth = 8

// CommandAnalysis classifies a shell command string for hook enforcement.
type CommandAnalysis struct {
	InfraMutating bool
	Rollback      bool
	GeneralWrite  bool
	Opaque        bool
	Reasons       []string
}

// IsMutating reports whether the command performs any mutating or opaque action.
func (a CommandAnalysis) IsMutating() bool {
	return a.InfraMutating || a.Rollback || a.GeneralWrite || a.Opaque
}

// RequiresInfraGate reports whether the command touches infrastructure, performs a
// rollback, or uses an opaque/evasive execution pattern that cannot be verified safe.
func (a CommandAnalysis) RequiresInfraGate() bool {
	return a.InfraMutating || a.Rollback || a.Opaque
}

func (a *CommandAnalysis) merge(other CommandAnalysis) {
	if other.InfraMutating {
		a.InfraMutating = true
	}
	if other.Rollback {
		a.Rollback = true
	}
	if other.GeneralWrite {
		a.GeneralWrite = true
	}
	if other.Opaque {
		a.Opaque = true
	}
	for _, r := range other.Reasons {
		a.addReason(r)
	}
}

func (a *CommandAnalysis) addReason(reason string) {
	for _, existing := range a.Reasons {
		if existing == reason {
			return
		}
	}
	a.Reasons = append(a.Reasons, reason)
}

// AnalyzeCommand parses a shell command line into compound lists, pipelines,
// substitutions, wrappers, and subcommands to detect mutating, rollback, and
// opaque execution patterns.
func AnalyzeCommand(command string) CommandAnalysis {
	return analyzeCommandDepth(command, 0)
}

func analyzeCommandDepth(command string, depth int) CommandAnalysis {
	var out CommandAnalysis
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return out
	}
	if depth >= maxCmdParseDepth {
		out.Opaque = true
		out.addReason("max command nesting depth exceeded")
		return out
	}

	tokens, embedded, unclosed := tokenizeShell(trimmed)
	if unclosed {
		out.Opaque = true
		out.addReason("unclosed shell quote or substitution")
	}
	for _, sub := range embedded {
		out.merge(analyzeCommandDepth(sub, depth+1))
	}

	pipelines := splitPipelines(tokens)
	for _, pipeline := range pipelines {
		for stageIdx, stage := range pipeline {
			out.merge(analyzeSimpleCommand(stage, stageIdx, depth))
		}
	}
	return out
}

type shellTokenKind int

const (
	tokWord  shellTokenKind = iota
	tokSep                  // ; && || & \n
	tokPipe                 // | |&
	tokGroup                // ( ) { }
	tokRedir                // > >> >| &> &>> < << <<< <>
)

type shellToken struct {
	kind            shellTokenKind
	text            string
	raw             string
	hasVarExpansion bool
	quoted          bool
}

// tokenizeShell lexes POSIX/bash shell input into words, operators, and redirections,
// while extracting embedded command substitutions $(...), `...`, <(...), >(...).
func tokenizeShell(input string) (tokens []shellToken, embedded []string, unclosed bool) {
	n := len(input)
	i := 0

	var cur strings.Builder
	var curRaw strings.Builder
	hasCur := false
	curVar := false
	curQuoted := false

	flushWord := func() {
		if !hasCur {
			return
		}
		tokens = append(tokens, shellToken{
			kind:            tokWord,
			text:            cur.String(),
			raw:             curRaw.String(),
			hasVarExpansion: curVar,
			quoted:          curQuoted,
		})
		cur.Reset()
		curRaw.Reset()
		hasCur = false
		curVar = false
		curQuoted = false
	}

	for i < n {
		ch := input[i]

		// Comments start at # when beginning a new token.
		if ch == '#' && !hasCur {
			for i < n && input[i] != '\n' {
				i++
			}
			continue
		}

		// Whitespace (other than newline, which is a command separator).
		if ch == ' ' || ch == '\t' || ch == '\r' {
			flushWord()
			i++
			continue
		}

		// Newline separates commands.
		if ch == '\n' {
			flushWord()
			tokens = append(tokens, shellToken{kind: tokSep, text: "\n", raw: "\n"})
			i++
			continue
		}

		// Backslash escape outside quotes.
		if ch == '\\' {
			if i+1 < n && input[i+1] == '\n' {
				// Line continuation.
				i += 2
				continue
			}
			hasCur = true
			if i+1 < n {
				cur.WriteByte(input[i+1])
				curRaw.WriteString(input[i : i+2])
				i += 2
			} else {
				cur.WriteByte('\\')
				curRaw.WriteByte('\\')
				i++
			}
			continue
		}

		// Single quotes: completely literal.
		if ch == '\'' {
			hasCur = true
			curQuoted = true
			curRaw.WriteByte('\'')
			i++
			closed := false
			for i < n {
				if input[i] == '\'' {
					curRaw.WriteByte('\'')
					i++
					closed = true
					break
				}
				cur.WriteByte(input[i])
				curRaw.WriteByte(input[i])
				i++
			}
			if !closed {
				unclosed = true
			}
			continue
		}

		// Double quotes: allow escapes, variable expansion, $(), and backticks.
		if ch == '"' {
			hasCur = true
			curQuoted = true
			curRaw.WriteByte('"')
			i++
			closed := false
			for i < n {
				c := input[i]
				if c == '"' {
					curRaw.WriteByte('"')
					i++
					closed = true
					break
				}
				if c == '\\' && i+1 < n {
					next := input[i+1]
					if next == '\n' {
						i += 2
						continue
					}
					if next == '"' || next == '\\' || next == '$' || next == '`' {
						cur.WriteByte(next)
						curRaw.WriteString(input[i : i+2])
						i += 2
						continue
					}
				}
				if c == '$' && i+1 < n && input[i+1] == '(' {
					sub, nextIdx, ok := extractParenSub(input, i+2)
					if !ok {
						unclosed = true
					}
					if strings.TrimSpace(sub) != "" {
						embedded = append(embedded, sub)
					}
					cur.WriteString(input[i:nextIdx])
					curRaw.WriteString(input[i:nextIdx])
					curVar = true
					i = nextIdx
					continue
				}
				if c == '`' {
					sub, nextIdx, ok := extractBacktickSub(input, i+1)
					if !ok {
						unclosed = true
					}
					if strings.TrimSpace(sub) != "" {
						embedded = append(embedded, sub)
					}
					cur.WriteString(input[i:nextIdx])
					curRaw.WriteString(input[i:nextIdx])
					curVar = true
					i = nextIdx
					continue
				}
				if c == '$' && i+1 < n && isVarStartByte(input[i+1]) {
					curVar = true
				}
				cur.WriteByte(c)
				curRaw.WriteByte(c)
				i++
			}
			if !closed {
				unclosed = true
			}
			continue
		}

		// Command substitution $(...) outside quotes.
		if ch == '$' && i+1 < n && input[i+1] == '(' {
			hasCur = true
			sub, nextIdx, ok := extractParenSub(input, i+2)
			if !ok {
				unclosed = true
			}
			if strings.TrimSpace(sub) != "" {
				embedded = append(embedded, sub)
			}
			cur.WriteString(input[i:nextIdx])
			curRaw.WriteString(input[i:nextIdx])
			curVar = true
			i = nextIdx
			continue
		}

		// Process substitution <(...) or >(...) outside quotes.
		if (ch == '<' || ch == '>') && i+1 < n && input[i+1] == '(' {
			hasCur = true
			sub, nextIdx, ok := extractParenSub(input, i+2)
			if !ok {
				unclosed = true
			}
			if strings.TrimSpace(sub) != "" {
				embedded = append(embedded, sub)
			}
			cur.WriteString(input[i:nextIdx])
			curRaw.WriteString(input[i:nextIdx])
			i = nextIdx
			continue
		}

		// Backtick command substitution outside quotes.
		if ch == '`' {
			hasCur = true
			sub, nextIdx, ok := extractBacktickSub(input, i+1)
			if !ok {
				unclosed = true
			}
			if strings.TrimSpace(sub) != "" {
				embedded = append(embedded, sub)
			}
			cur.WriteString(input[i:nextIdx])
			curRaw.WriteString(input[i:nextIdx])
			curVar = true
			i = nextIdx
			continue
		}

		// Control & pipeline operators.
		if ch == ';' {
			flushWord()
			if i+1 < n && input[i+1] == ';' {
				tokens = append(tokens, shellToken{kind: tokSep, text: ";;", raw: ";;"})
				i += 2
			} else {
				tokens = append(tokens, shellToken{kind: tokSep, text: ";", raw: ";"})
				i++
			}
			continue
		}
		if ch == '|' {
			flushWord()
			if i+1 < n && input[i+1] == '|' {
				tokens = append(tokens, shellToken{kind: tokSep, text: "||", raw: "||"})
				i += 2
			} else if i+1 < n && input[i+1] == '&' {
				tokens = append(tokens, shellToken{kind: tokPipe, text: "|&", raw: "|&"})
				i += 2
			} else {
				tokens = append(tokens, shellToken{kind: tokPipe, text: "|", raw: "|"})
				i++
			}
			continue
		}
		if ch == '&' {
			flushWord()
			if i+1 < n && input[i+1] == '&' {
				tokens = append(tokens, shellToken{kind: tokSep, text: "&&", raw: "&&"})
				i += 2
			} else if i+1 < n && input[i+1] == '>' {
				if i+2 < n && input[i+2] == '>' {
					tokens = append(tokens, shellToken{kind: tokRedir, text: "&>>", raw: "&>>"})
					i += 3
				} else {
					tokens = append(tokens, shellToken{kind: tokRedir, text: "&>", raw: "&>"})
					i += 2
				}
			} else {
				tokens = append(tokens, shellToken{kind: tokSep, text: "&", raw: "&"})
				i++
			}
			continue
		}

		// Subshell parens.
		if ch == '(' || ch == ')' {
			flushWord()
			s := string(ch)
			tokens = append(tokens, shellToken{kind: tokGroup, text: s, raw: s})
			i++
			continue
		}

		// Redirections > and < (including optional leading fd digit if current word is purely digits).
		if ch == '>' || ch == '<' {
			prefix := ""
			if hasCur && !curQuoted && isAllDigits(cur.String()) {
				prefix = cur.String()
				cur.Reset()
				curRaw.Reset()
				hasCur = false
				curVar = false
				curQuoted = false
			} else {
				flushWord()
			}
			op, step := readRedirOp(input, i)
			tokens = append(tokens, shellToken{kind: tokRedir, text: prefix + op, raw: prefix + op})
			i += step
			continue
		}

		// Unquoted variable reference.
		if ch == '$' && i+1 < n && isVarStartByte(input[i+1]) {
			curVar = true
		}

		hasCur = true
		cur.WriteByte(ch)
		curRaw.WriteByte(ch)
		i++
	}

	flushWord()
	return tokens, embedded, unclosed
}

func readRedirOp(input string, i int) (string, int) {
	n := len(input)
	ch := input[i]
	if ch == '>' {
		if i+1 < n {
			switch input[i+1] {
			case '>':
				return ">>", 2
			case '&':
				return ">&", 2
			case '|':
				return ">|", 2
			}
		}
		return ">", 1
	}
	// ch == '<'
	if i+2 < n && input[i+1] == '<' && input[i+2] == '<' {
		return "<<<", 3
	}
	if i+1 < n {
		switch input[i+1] {
		case '<':
			return "<<", 2
		case '&':
			return "<&", 2
		case '>':
			return "<>", 2
		}
	}
	return "<", 1
}

// extractParenSub reads from right after "$(" or "<(" until the matching ")".
func extractParenSub(input string, start int) (string, int, bool) {
	n := len(input)
	i := start
	depth := 1
	inSingle := false
	inDouble := false
	for i < n {
		c := input[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			i++
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < n {
				i += 2
				continue
			}
			if c == '"' {
				inDouble = false
				i++
				continue
			}
			if c == '$' && i+1 < n && input[i+1] == '(' {
				depth++
				i += 2
				continue
			}
			i++
			continue
		}
		if c == '\\' && i+1 < n {
			i += 2
			continue
		}
		if c == '\'' {
			inSingle = true
			i++
			continue
		}
		if c == '"' {
			inDouble = true
			i++
			continue
		}
		if c == '(' {
			depth++
			i++
			continue
		}
		if c == ')' {
			depth--
			if depth == 0 {
				return input[start:i], i + 1, true
			}
			i++
			continue
		}
		i++
	}
	return input[start:n], n, false
}

// extractBacktickSub reads from right after "`" until the closing unescaped "`".
func extractBacktickSub(input string, start int) (string, int, bool) {
	n := len(input)
	i := start
	var b strings.Builder
	for i < n {
		c := input[i]
		if c == '\\' && i+1 < n {
			next := input[i+1]
			if next == '`' || next == '$' || next == '\\' {
				b.WriteByte(next)
				i += 2
				continue
			}
		}
		if c == '`' {
			return b.String(), i + 1, true
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), n, false
}

func isVarStartByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '{' ||
		(b >= '0' && b <= '9') || b == '@' || b == '*' || b == '?' || b == '!' || b == '#' || b == '-'
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// splitPipelines groups tokens into lists of pipelines, each pipeline being a slice of stages.
func splitPipelines(tokens []shellToken) [][][]shellToken {
	var pipelines [][][]shellToken
	var curPipeline [][]shellToken
	var curStage []shellToken

	flushStage := func() {
		if len(curStage) > 0 {
			curPipeline = append(curPipeline, curStage)
			curStage = nil
		}
	}
	flushPipeline := func() {
		flushStage()
		if len(curPipeline) > 0 {
			pipelines = append(pipelines, curPipeline)
			curPipeline = nil
		}
	}

	for _, tok := range tokens {
		switch tok.kind {
		case tokSep:
			flushPipeline()
		case tokPipe:
			flushStage()
		case tokGroup:
			// Treat subshell parentheses as stage boundaries so commands inside (...) are inspected cleanly.
			flushPipeline()
		default:
			if tok.kind == tokWord && !tok.quoted && (tok.text == "{" || tok.text == "}") {
				flushPipeline()
				continue
			}
			curStage = append(curStage, tok)
		}
	}
	flushPipeline()
	return pipelines
}

func analyzeSimpleCommand(stage []shellToken, stageIdx int, depth int) CommandAnalysis {
	var out CommandAnalysis

	// 1. Strip redirections while detecting file writes and here-strings.
	var words []shellToken
	hasStdinRedir := false
	for i := 0; i < len(stage); i++ {
		tok := stage[i]
		if tok.kind == tokRedir {
			var target string
			var hasTarget bool
			if i+1 < len(stage) && stage[i+1].kind == tokWord {
				target = stage[i+1].text
				hasTarget = true
				i++
			}
			if isOutputRedir(tok.text) {
				if isFileWriteRedir(tok.text, target, hasTarget) {
					out.GeneralWrite = true
					out.addReason("output redirection")
				}
			}
			if isInputRedir(tok.text) {
				hasStdinRedir = true
				if strings.HasSuffix(tok.text, "<<<") && hasTarget && strings.TrimSpace(target) != "" {
					out.merge(analyzeCommandDepth(target, depth+1))
				}
			}
			continue
		}
		if tok.kind == tokWord {
			words = append(words, tok)
		}
	}

	// 2. Strip leading shell keywords (!, time, then, do, else, if, elif, while, until, coproc).
	words = stripLeadingKeywords(words)

	// 3. Strip leading environment variable assignments (FOO=bar cmd ...).
	words = stripLeadingEnvAssigns(words)

	if len(words) == 0 {
		return out
	}

	// 4. Unwrap transparent command wrappers (sudo, env, command, nohup, timeout, xargs, etc.).
	words, wrapperAnalysis, stop := unwrapWrappers(words, depth)
	out.merge(wrapperAnalysis)
	if stop || len(words) == 0 {
		return out
	}

	bin := normalizeBinaryName(words[0].text)
	args := words[1:]

	// If the binary name itself contains dynamic variable expansion, we cannot inspect it.
	if words[0].hasVarExpansion {
		out.Opaque = true
		out.addReason("dynamic command name via variable expansion")
		return out
	}

	// 5. Check shells (sh, bash, zsh, dash, ksh, ash, csh, tcsh, fish).
	if isShellBinary(bin) {
		out.merge(analyzeShellInvocation(bin, args, stageIdx > 0, hasStdinRedir, depth))
		return out
	}

	// 6. Check eval.
	if bin == "eval" {
		out.Opaque = true
		out.addReason("eval dynamic execution")
		if len(args) > 0 {
			joined := joinTokenTexts(args)
			out.merge(analyzeCommandDepth(joined, depth+1))
		}
		return out
	}

	// 7. Check inline script runners and interpreters fed via pipe/stdin.
	if runnerReason, isOpaque := checkInlineScriptRunner(bin, args, stageIdx > 0, hasStdinRedir); isOpaque {
		out.Opaque = true
		out.addReason(runnerReason)
		return out
	}

	// 8. Check source / dot sourcing dynamic scripts.
	if bin == "source" || bin == "." {
		out.Opaque = true
		out.addReason("shell script sourcing")
		return out
	}

	// 9. Classify infra CLI subcommands (flag-aware).
	if classifyInfraCommand(bin, args, &out) {
		return out
	}

	// 10. Classify general mutating commands (git, rm, sed -i, curl -X POST, etc.).
	classifyGeneralWriteCommand(bin, args, &out)
	return out
}

func isOutputRedir(op string) bool {
	// Strip optional leading fd digits.
	s := strings.TrimLeft(op, "0123456789")
	return s == ">" || s == ">>" || s == ">|" || s == "&>" || s == "&>>" || s == ">&" || s == "<>"
}

func isInputRedir(op string) bool {
	s := strings.TrimLeft(op, "0123456789")
	return s == "<" || s == "<<" || s == "<<<" || s == "<>"
}

func isFileWriteRedir(op, target string, hasTarget bool) bool {
	s := strings.TrimLeft(op, "0123456789")
	if !hasTarget {
		return false
	}
	trimmed := strings.TrimSpace(target)
	if trimmed == "/dev/null" {
		return false
	}
	if s == ">&" {
		// fd duplication like 2>&1 or 2>&- is not a file write; >&file IS a file write.
		if trimmed == "-" || isAllDigits(trimmed) {
			return false
		}
	}
	return true
}

func stripLeadingKeywords(words []shellToken) []shellToken {
	for len(words) > 0 {
		if words[0].quoted {
			break
		}
		switch words[0].text {
		case "!", "then", "else", "do", "if", "elif", "while", "until", "coproc":
			words = words[1:]
		default:
			return words
		}
	}
	return words
}

func stripLeadingEnvAssigns(words []shellToken) []shellToken {
	for len(words) > 0 {
		if isEnvAssignToken(words[0]) {
			words = words[1:]
			continue
		}
		break
	}
	return words
}

func isEnvAssignToken(tok shellToken) bool {
	// Check raw form so quoted "FOO=bar" is not mistaken for an assignment.
	eqIdx := strings.IndexByte(tok.raw, '=')
	if eqIdx <= 0 {
		return false
	}
	name := tok.raw[:eqIdx]
	for i, r := range name {
		if i == 0 {
			if !unicode.IsLetter(r) && r != '_' {
				return false
			}
		} else {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
				return false
			}
		}
	}
	return true
}

func normalizeBinaryName(raw string) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return ""
	}
	base := path.Base(strings.ReplaceAll(cleaned, "\\", "/"))
	return strings.ToLower(base)
}

func unwrapWrappers(words []shellToken, depth int) ([]shellToken, CommandAnalysis, bool) {
	var extra CommandAnalysis
	for iter := 0; iter < maxCmdParseDepth && len(words) > 0; iter++ {
		if words[0].hasVarExpansion {
			return words, extra, false
		}
		bin := normalizeBinaryName(words[0].text)
		args := words[1:]

		switch bin {
		case "sudo":
			rest := skipFlags(args, map[string]bool{
				"-u": true, "--user": true,
				"-g": true, "--group": true,
				"-h": true, "--host": true,
				"-p": true, "--prompt": true,
				"-r": true, "--role": true,
				"-t": true, "--type": true,
				"-T": true, "--command-timeout": true,
				"-C": true, "--close-from": true,
				"-D": true, "--chdir": true,
				"-R": true, "--chroot": true,
				"-U": true, "--other-user": true,
			})
			words = stripLeadingEnvAssigns(rest)
		case "doas":
			rest := skipFlags(args, map[string]bool{"-u": true, "-C": true})
			words = stripLeadingEnvAssigns(rest)
		case "env":
			i := 0
			for i < len(args) {
				t := args[i].text
				if t == "--" {
					i++
					break
				}
				if t == "-S" || t == "--split-string" {
					if i+1 < len(args) {
						extra.merge(analyzeCommandDepth(args[i+1].text, depth+1))
						i += 2
						continue
					}
				}
				if strings.HasPrefix(t, "--split-string=") {
					extra.merge(analyzeCommandDepth(strings.TrimPrefix(t, "--split-string="), depth+1))
					i++
					continue
				}
				if t == "-u" || t == "--unset" || t == "-C" || t == "--chdir" ||
					t == "--block-signal" || t == "--default-signal" || t == "--ignore-signal" {
					i += 2
					continue
				}
				if strings.HasPrefix(t, "-") && t != "-" {
					i++
					continue
				}
				if isEnvAssignToken(args[i]) {
					i++
					continue
				}
				break
			}
			words = args[i:]
		case "command":
			// `command -v` and `command -V` only query command paths (read-only).
			i := 0
			queryOnly := false
			for i < len(args) {
				t := args[i].text
				if t == "--" {
					i++
					break
				}
				if strings.HasPrefix(t, "-") && len(t) > 1 {
					if strings.ContainsAny(t[1:], "vV") {
						queryOnly = true
					}
					i++
					continue
				}
				break
			}
			if queryOnly {
				return nil, extra, true
			}
			words = args[i:]
		case "nohup", "builtin":
			words = skipFlags(args, nil)
		case "nice":
			words = skipFlags(args, map[string]bool{"-n": true, "--adjustment": true})
		case "ionice":
			words = skipFlags(args, map[string]bool{
				"-c": true, "--class": true,
				"-n": true, "--classdata": true,
				"-p": true, "-P": true, "-u": true,
			})
		case "stdbuf":
			words = skipFlags(args, map[string]bool{
				"-i": true, "--input": true,
				"-o": true, "--output": true,
				"-e": true, "--error": true,
			})
		case "time":
			words = skipFlags(args, map[string]bool{
				"-f": true, "--format": true,
				"-o": true, "--output": true,
			})
		case "timeout":
			rest := skipFlags(args, map[string]bool{
				"-k": true, "--kill-after": true,
				"-s": true, "--signal": true,
			})
			// Skip the mandatory duration argument.
			if len(rest) > 0 {
				words = rest[1:]
			} else {
				words = nil
			}
		case "exec":
			words = skipFlags(args, map[string]bool{"-a": true})
		case "xargs":
			words = skipFlags(args, map[string]bool{
				"-I": true, "--replace": true,
				"-L": true, "--max-lines": true,
				"-n": true, "--max-args": true,
				"-P": true, "--max-procs": true,
				"-s": true, "--max-chars": true,
				"-d": true, "--delimiter": true,
				"-E": true, "--eof": true,
				"-a": true, "--arg-file": true,
				"--process-slot-var": true,
			})
			// xargs with no command defaults to echo (read-only).
			if len(words) == 0 {
				return nil, extra, true
			}
		case "watch":
			execMode := false
			i := 0
			valueFlags := map[string]bool{
				"-n": true, "--interval": true,
				"-d": true, "--differences": true,
			}
			for i < len(args) {
				t := args[i].text
				if t == "--" {
					i++
					break
				}
				if t == "-x" || t == "--exec" {
					execMode = true
					i++
					continue
				}
				if valueFlags[t] {
					i += 2
					continue
				}
				if strings.HasPrefix(t, "-") && len(t) > 1 {
					i++
					continue
				}
				break
			}
			rest := args[i:]
			if execMode {
				words = rest
			} else {
				extra.merge(analyzeCommandDepth(joinTokenTexts(rest), depth+1))
				return nil, extra, true
			}
		default:
			return words, extra, false
		}
	}
	return words, extra, false
}

func skipFlags(args []shellToken, valueFlags map[string]bool) []shellToken {
	i := 0
	for i < len(args) {
		t := args[i].text
		if t == "--" {
			i++
			break
		}
		if !strings.HasPrefix(t, "-") || t == "-" {
			break
		}
		if strings.Contains(t, "=") {
			i++
			continue
		}
		if valueFlags != nil && valueFlags[t] {
			i += 2
			continue
		}
		// Handle attached short value flag like -I{} or -n1 when the 2-char prefix is a known value flag.
		if len(t) > 2 && valueFlags != nil && valueFlags[t[:2]] {
			i++
			continue
		}
		i++
	}
	if i > len(args) {
		return nil
	}
	return args[i:]
}

func isShellBinary(bin string) bool {
	switch bin {
	case "sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "csh", "tcsh", "fish":
		return true
	default:
		return false
	}
}

func analyzeShellInvocation(bin string, args []shellToken, isPipeTarget bool, hasStdinRedir bool, depth int) CommandAnalysis {
	var out CommandAnalysis

	hasC := false
	hasS := false
	i := 0
	for i < len(args) {
		t := args[i].text
		if t == "--" {
			i++
			break
		}
		if t == "-o" || t == "+o" {
			i += 2
			continue
		}
		if (strings.HasPrefix(t, "-") || strings.HasPrefix(t, "+")) && len(t) > 1 {
			if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") {
				if strings.ContainsRune(t[1:], 'c') {
					hasC = true
				}
				if strings.ContainsRune(t[1:], 's') {
					hasS = true
				}
			}
			i++
			continue
		}
		break
	}

	if hasC {
		if i >= len(args) {
			out.Opaque = true
			out.addReason(bin + " -c missing script argument")
			return out
		}
		scriptTok := args[i]
		script := scriptTok.text
		if scriptTok.hasVarExpansion || containsShellVarRef(script) {
			out.Opaque = true
			out.addReason(bin + " -c with dynamic variable")
		}
		out.merge(analyzeCommandDepth(script, depth+1))
		return out
	}

	if isPipeTarget {
		out.Opaque = true
		out.addReason("pipe to " + bin)
		return out
	}

	if hasStdinRedir || hasS {
		out.Opaque = true
		out.addReason(bin + " reading commands from stdin")
		return out
	}

	if i < len(args) {
		out.Opaque = true
		out.addReason(bin + " executing script file")
	}
	return out
}

func containsShellVarRef(script string) bool {
	for i := 0; i < len(script); i++ {
		if script[i] == '\\' && i+1 < len(script) {
			i++
			continue
		}
		if script[i] == '$' && i+1 < len(script) {
			next := script[i+1]
			// $(...) is recursively inspected separately; flag $VAR / ${VAR} / $1 / $@ etc.
			if next != '(' && isVarStartByte(next) {
				return true
			}
		}
	}
	return false
}

func checkInlineScriptRunner(bin string, args []shellToken, isPipeTarget bool, hasStdinRedir bool) (string, bool) {
	isPython := bin == "python" || bin == "python2" || bin == "python3" || strings.HasPrefix(bin, "python3.") || strings.HasPrefix(bin, "python2.")
	isNode := bin == "node" || bin == "nodejs"
	isDeno := bin == "deno"
	isBun := bin == "bun"
	isRuby := bin == "ruby"
	isPerl := bin == "perl"
	isPHP := bin == "php"
	isPwsh := bin == "pwsh" || bin == "powershell"
	isOsa := bin == "osascript"

	if !(isPython || isNode || isDeno || isBun || isRuby || isPerl || isPHP || isPwsh || isOsa) {
		return "", false
	}

	if isPipeTarget {
		return "pipe to " + bin, true
	}

	for _, tok := range args {
		t := tok.text
		lower := strings.ToLower(t)
		if t == "--" {
			break
		}
		switch {
		case isPython:
			if t == "-c" || (strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.ContainsRune(t[1:], 'c')) {
				return "inline python execution (-c)", true
			}
		case isNode || isBun:
			if t == "-e" || t == "--eval" || t == "-p" || t == "--print" ||
				strings.HasPrefix(t, "--eval=") || strings.HasPrefix(t, "--print=") {
				return "inline " + bin + " execution", true
			}
		case isDeno:
			if lower == "eval" {
				return "inline deno eval execution", true
			}
		case isRuby:
			if t == "-e" || (strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.ContainsRune(t[1:], 'e')) {
				return "inline ruby execution (-e)", true
			}
		case isPerl:
			if t == "-e" || t == "-E" || (strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.ContainsAny(t[1:], "eE")) {
				return "inline perl execution (-e)", true
			}
		case isPHP:
			if t == "-r" || (strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.ContainsRune(t[1:], 'r')) {
				return "inline php execution (-r)", true
			}
		case isPwsh:
			if lower == "-c" || lower == "-command" || lower == "-e" || lower == "-encodedcommand" {
				return "inline powershell execution", true
			}
		case isOsa:
			if t == "-e" {
				return "inline osascript execution (-e)", true
			}
		}
	}

	if hasStdinRedir && len(args) == 0 {
		return bin + " reading script from stdin", true
	}
	return "", false
}

func classifyInfraCommand(bin string, args []shellToken, out *CommandAnalysis) bool {
	switch bin {
	case "kubectl", "oc":
		pos := extractPositionals(args, kubectlValueFlags)
		if len(pos) == 0 {
			return true
		}
		sub := strings.ToLower(pos[0])
		switch sub {
		case "rollout":
			if len(pos) >= 2 {
				sub2 := strings.ToLower(pos[1])
				switch sub2 {
				case "undo":
					out.Rollback = true
					out.addReason("kubectl rollout undo")
				case "restart", "pause", "resume":
					out.InfraMutating = true
					out.addReason("kubectl rollout " + sub2)
				}
			}
		case "apply", "delete", "patch", "edit", "scale", "autoscale", "create",
			"replace", "set", "cordon", "uncordon", "drain", "taint", "label",
			"annotate", "expose", "run", "exec", "cp", "debug":
			out.InfraMutating = true
			out.addReason("kubectl " + sub)
		}
		return true

	case "terraform", "tofu":
		pos := extractPositionals(args, map[string]bool{"-chdir": true})
		if len(pos) == 0 {
			return true
		}
		sub := strings.ToLower(pos[0])
		switch sub {
		case "apply", "destroy", "import", "taint", "untaint", "force-unlock":
			out.InfraMutating = true
			out.addReason(bin + " " + sub)
		case "state":
			if len(pos) >= 2 {
				sub2 := strings.ToLower(pos[1])
				switch sub2 {
				case "rm", "mv", "push", "replace-provider":
					out.InfraMutating = true
					out.addReason(bin + " state " + sub2)
				}
			}
		}
		return true

	case "helm":
		pos := extractPositionals(args, helmValueFlags)
		if len(pos) == 0 {
			return true
		}
		sub := strings.ToLower(pos[0])
		switch sub {
		case "rollback":
			out.Rollback = true
			out.addReason("helm rollback")
		case "upgrade", "install", "uninstall", "delete", "del", "purge":
			out.InfraMutating = true
			out.addReason("helm " + sub)
		}
		return true

	case "systemctl":
		pos := extractPositionals(args, systemctlValueFlags)
		if len(pos) == 0 {
			return true
		}
		sub := strings.ToLower(pos[0])
		switch sub {
		case "restart", "stop", "start", "reload", "reload-or-restart", "try-restart",
			"try-reload-or-restart", "kill", "enable", "disable", "mask", "unmask",
			"revert", "daemon-reload", "daemon-reexec", "reset-failed", "reboot",
			"poweroff", "halt", "edit", "set-property", "isolate":
			out.InfraMutating = true
			out.addReason("systemctl " + sub)
		}
		return true

	case "docker", "podman", "nerdctl":
		pos := extractPositionals(args, dockerValueFlags)
		if len(pos) == 0 {
			return true
		}
		sub := strings.ToLower(pos[0])
		switch sub {
		case "rm", "rmi", "stop", "kill", "restart", "start", "run", "exec",
			"create", "pause", "unpause", "update", "rename", "prune", "push",
			"load", "import", "deploy", "cp", "commit":
			out.InfraMutating = true
			out.addReason(bin + " " + sub)
		case "container":
			if len(pos) >= 2 {
				switch strings.ToLower(pos[1]) {
				case "rm", "stop", "kill", "restart", "start", "run", "exec", "create", "prune", "pause", "unpause", "update", "rename", "cp", "commit":
					out.InfraMutating = true
					out.addReason(bin + " container " + strings.ToLower(pos[1]))
				}
			}
		case "image":
			if len(pos) >= 2 {
				switch strings.ToLower(pos[1]) {
				case "rm", "prune", "push", "load", "import":
					out.InfraMutating = true
					out.addReason(bin + " image " + strings.ToLower(pos[1]))
				}
			}
		case "volume":
			if len(pos) >= 2 {
				switch strings.ToLower(pos[1]) {
				case "rm", "create", "prune":
					out.InfraMutating = true
					out.addReason(bin + " volume " + strings.ToLower(pos[1]))
				}
			}
		case "network":
			if len(pos) >= 2 {
				switch strings.ToLower(pos[1]) {
				case "rm", "create", "connect", "disconnect", "prune":
					out.InfraMutating = true
					out.addReason(bin + " network " + strings.ToLower(pos[1]))
				}
			}
		case "service":
			if len(pos) >= 2 {
				sub2 := strings.ToLower(pos[1])
				if sub2 == "rollback" {
					out.Rollback = true
					out.addReason(bin + " service rollback")
				} else if sub2 == "create" || sub2 == "update" || sub2 == "scale" || sub2 == "rm" {
					out.InfraMutating = true
					out.addReason(bin + " service " + sub2)
				}
			}
		case "stack":
			if len(pos) >= 2 {
				switch strings.ToLower(pos[1]) {
				case "deploy", "rm":
					out.InfraMutating = true
					out.addReason(bin + " stack " + strings.ToLower(pos[1]))
				}
			}
		case "compose":
			if len(pos) >= 2 {
				switch strings.ToLower(pos[1]) {
				case "up", "down", "restart", "stop", "start", "rm", "kill", "exec", "run", "scale":
					out.InfraMutating = true
					out.addReason(bin + " compose " + strings.ToLower(pos[1]))
				}
			}
		case "system":
			if len(pos) >= 2 && strings.ToLower(pos[1]) == "prune" {
				out.InfraMutating = true
				out.addReason(bin + " system prune")
			}
		}
		return true
	}
	return false
}

func classifyGeneralWriteCommand(bin string, args []shellToken, out *CommandAnalysis) {
	switch bin {
	case "rm", "rmdir", "mv", "cp", "chmod", "chown", "chgrp", "dd", "mkfs",
		"truncate", "tee", "ln", "mkdir", "touch", "install", "unlink", "shred", "patch":
		out.GeneralWrite = true
		out.addReason("filesystem write: " + bin)
		return

	case "sed":
		for _, tok := range args {
			t := tok.text
			if t == "--" {
				break
			}
			if t == "-i" || t == "--in-place" || strings.HasPrefix(t, "--in-place=") ||
				(strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.ContainsRune(t[1:], 'i')) {
				out.GeneralWrite = true
				out.addReason("sed in-place edit")
				return
			}
		}
		return

	case "git":
		pos := extractPositionals(args, gitValueFlags)
		if len(pos) == 0 {
			return
		}
		sub := strings.ToLower(pos[0])
		switch sub {
		case "push", "commit", "merge", "rebase", "cherry-pick", "revert", "clean", "am", "apply", "rm", "mv", "reset":
			out.GeneralWrite = true
			out.addReason("git " + sub)
		}
		return

	case "curl":
		for i := 0; i < len(args); i++ {
			t := args[i].text
			lower := strings.ToLower(t)
			if t == "-X" || t == "--request" {
				if i+1 < len(args) && isMutatingHTTPMethod(args[i+1].text) {
					out.GeneralWrite = true
					out.addReason("curl " + strings.ToUpper(args[i+1].text))
					return
				}
				i++
				continue
			}
			if strings.HasPrefix(t, "-X") && len(t) > 2 && isMutatingHTTPMethod(t[2:]) {
				out.GeneralWrite = true
				out.addReason("curl " + strings.ToUpper(t[2:]))
				return
			}
			if strings.HasPrefix(lower, "--request=") && isMutatingHTTPMethod(t[len("--request="):]) {
				out.GeneralWrite = true
				out.addReason("curl " + strings.ToUpper(t[len("--request="):]))
				return
			}
			switch lower {
			case "-d", "--data", "--data-ascii", "--data-binary", "--data-raw", "--data-urlencode",
				"--json", "-f", "--form", "--form-string", "-t", "--upload-file":
				// Note: lowercase -f in curl is --fail (read-only), uppercase -F is --form (write)!
				if t == "-f" || t == "-t" {
					continue
				}
				out.GeneralWrite = true
				out.addReason("curl mutating request (" + t + ")")
				return
			}
			if strings.HasPrefix(lower, "--data=") || strings.HasPrefix(lower, "--data-raw=") ||
				strings.HasPrefix(lower, "--data-binary=") || strings.HasPrefix(lower, "--json=") ||
				strings.HasPrefix(lower, "--form=") || strings.HasPrefix(lower, "--upload-file=") {
				out.GeneralWrite = true
				out.addReason("curl mutating request")
				return
			}
		}
		return

	case "wget":
		for i := 0; i < len(args); i++ {
			t := args[i].text
			lower := strings.ToLower(t)
			if strings.HasPrefix(lower, "--post-data") || strings.HasPrefix(lower, "--post-file") ||
				strings.HasPrefix(lower, "--body-data") || strings.HasPrefix(lower, "--body-file") {
				out.GeneralWrite = true
				out.addReason("wget mutating request")
				return
			}
			if lower == "--method" && i+1 < len(args) && isMutatingHTTPMethod(args[i+1].text) {
				out.GeneralWrite = true
				out.addReason("wget " + strings.ToUpper(args[i+1].text))
				return
			}
			if strings.HasPrefix(lower, "--method=") && isMutatingHTTPMethod(t[len("--method="):]) {
				out.GeneralWrite = true
				out.addReason("wget " + strings.ToUpper(t[len("--method="):]))
				return
			}
		}
		return
	}
}

func isMutatingHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "DELETE", "PATCH":
		return true
	default:
		return false
	}
}

// extractPositionals returns non-flag arguments in order while skipping known value-taking flags.
func extractPositionals(args []shellToken, valueFlags map[string]bool) []string {
	var pos []string
	for i := 0; i < len(args); i++ {
		t := args[i].text
		if t == "--" {
			for j := i + 1; j < len(args); j++ {
				pos = append(pos, args[j].text)
			}
			break
		}
		if strings.HasPrefix(t, "-") && t != "-" {
			if strings.Contains(t, "=") {
				continue
			}
			if valueFlags != nil && valueFlags[t] {
				i++
				continue
			}
			continue
		}
		pos = append(pos, t)
	}
	return pos
}

func joinTokenTexts(tokens []shellToken) string {
	parts := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		parts = append(parts, tok.text)
	}
	return strings.Join(parts, " ")
}

var kubectlValueFlags = map[string]bool{
	"-n": true, "--namespace": true,
	"--context": true, "--cluster": true, "--user": true,
	"--kubeconfig": true, "-s": true, "--server": true,
	"--token": true, "--as": true, "--as-group": true, "--as-uid": true,
	"--certificate-authority": true, "--client-certificate": true, "--client-key": true,
	"--cache-dir": true, "--request-timeout": true, "--tls-server-name": true,
	"--username": true, "--password": true, "--profile": true, "--profile-output": true,
	"-v": true, "--v": true, "--vmodule": true,
	"-o": true, "--output": true,
	"--impersonate": true, "--impersonate-group": true, "--impersonate-uid": true,
}

var helmValueFlags = map[string]bool{
	"-n": true, "--namespace": true,
	"--kube-context": true, "--kubeconfig": true, "--kube-apiserver": true,
	"--kube-as-user": true, "--kube-as-group": true, "--kube-ca-file": true,
	"--kube-token": true, "--kube-tls-server-name": true,
	"--registry-config": true, "--repository-cache": true, "--repository-config": true,
	"--burst-limit": true, "--qps": true,
}

var systemctlValueFlags = map[string]bool{
	"-H": true, "--host": true,
	"-M": true, "--machine": true,
	"-t": true, "--type": true,
	"--state": true, "-p": true, "--property": true,
	"-n": true, "--lines": true,
	"-o": true, "--output": true,
	"--root": true, "-s": true, "--signal": true,
	"--kill-who": true, "--what": true,
}

var dockerValueFlags = map[string]bool{
	"-H": true, "--host": true,
	"-c": true, "--context": true,
	"--config": true, "-l": true, "--log-level": true,
	"--tlscacert": true, "--tlscert": true, "--tlskey": true,
}

var gitValueFlags = map[string]bool{
	"-C": true, "-c": true,
	"--git-dir": true, "--work-tree": true,
	"--namespace": true, "--super-prefix": true, "--config-env": true,
}
