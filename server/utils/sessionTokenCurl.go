package utils

import (
	"fmt"
	"regexp"
	"strings"
)

// Reading the session out of a curl command, as "Copy as cURL" in the browser's dev tools makes it.

// reCurlCommand matches a paste that is a curl command, with or without a copied shell prompt.
var reCurlCommand = regexp.MustCompile(`(?i)^\s*(?:[$>]\s+)?curl(?:\.exe)?\s`)

func isCurlCommand(raw string) bool {
	return reCurlCommand.MatchString(raw)
}

// curlShortWithValue lists curl's one-letter options that take a value, so the value after -d or -o is
// not mistaken for an option of its own.
const curlShortWithValue = "AbcCdDeEFHKmoPQrtTuUwxXyYz"

// curlCredentialLines turns a curl command into the header lines ParseRawSessionTokens reads, and
// reports the host the command was for. The error is shown to the operator as it is.
func curlCredentialLines(raw string) (lines []string, host string, err error) {
	args, err := splitShellWords(raw)
	if err != nil {
		return nil, "", err
	}
	for len(args) > 0 && !strings.EqualFold(strings.TrimSuffix(strings.ToLower(args[0]), ".exe"), "curl") {
		args = args[1:]
	}

	addHeader := func(value string) {
		lines = append(lines, strings.NewReplacer("\r", " ", "\n", " ").Replace(value))
	}
	addCookies := func(value string) error {
		if !strings.Contains(value, "=") {
			return fmt.Errorf("This curl command reads its cookies from a file (%s), which cannot be read from here. "+
				"Paste the Cookie header instead.", value)
		}
		addHeader("Cookie: " + value)
		return nil
	}

	for i := 1; i < len(args); i++ {
		arg := args[i]
		// next is the value of an option: what follows it, or the next word.
		next := func(attached string) string {
			if attached != "" || i+1 >= len(args) {
				return attached
			}
			i++
			return args[i]
		}
		switch {
		case strings.HasPrefix(arg, "--"):
			name, attached, _ := strings.Cut(arg, "=")
			switch name {
			case "--header":
				addHeader(next(attached))
			case "--cookie":
				if err := addCookies(next(attached)); err != nil {
					return nil, "", err
				}
			case "--url":
				host = hostOfURL(next(attached))
			}
		case len(arg) > 1 && arg[0] == '-':
			// Letters can be joined, as in -sH 'Cookie: a=1', and a value can follow without a space.
			for j := 1; j < len(arg); j++ {
				if !strings.ContainsRune(curlShortWithValue, rune(arg[j])) {
					continue
				}
				value := next(arg[j+1:])
				if arg[j] == 'H' {
					addHeader(value)
				} else if arg[j] == 'b' {
					if err := addCookies(value); err != nil {
						return nil, "", err
					}
				}
				break
			}
		default:
			if h := hostOfURL(arg); h != "" && host == "" {
				host = h
			}
		}
	}
	return lines, host, nil
}

// splitShellWords splits a command line the way a shell would: single, double and $'...' quotes,
// backslash escapes, and commands continued over several lines. The Windows form of "Copy as cURL"
// escapes with ^, which is undone first.
func splitShellWords(raw string) ([]string, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	if strings.Contains(raw, "^\n") || strings.Contains(raw, `^"`) {
		raw = regexp.MustCompile(`\^(?s:(.))`).ReplaceAllStringFunc(raw, func(m string) string {
			if m == "^\n" {
				return " "
			}
			return m[1:]
		})
	}

	var words []string
	var word strings.Builder
	inWord := false
	in := []rune(raw)
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '\'' || c == '"' || (c == '$' && i+1 < len(in) && in[i+1] == '\''):
			ansi := c == '$'
			if ansi {
				i++
			}
			quote := in[i]
			inWord = true
			closed := false
			for i++; i < len(in); i++ {
				if in[i] == quote {
					closed = true
					break
				}
				if in[i] == '\\' && i+1 < len(in) && (ansi || (quote == '"' && strings.ContainsRune("\"\\$`\n", in[i+1]))) {
					i++
					switch {
					case ansi:
						i += writeANSIEscape(&word, in[i:]) - 1
					case in[i] != '\n':
						word.WriteRune(in[i])
					}
					continue
				}
				word.WriteRune(in[i])
			}
			if !closed {
				return nil, fmt.Errorf("This curl command is cut off: a quote is opened and never closed. " +
					"Copy the whole command and paste it again.")
			}
		case c == '\\' && i+1 < len(in):
			i++
			if in[i] != '\n' {
				word.WriteRune(in[i])
				inWord = true
			}
		case c == ' ' || c == '\t' || c == '\n':
			if inWord {
				words = append(words, word.String())
				word.Reset()
				inWord = false
			}
		default:
			word.WriteRune(c)
			inWord = true
		}
	}
	if inWord {
		words = append(words, word.String())
	}
	return words, nil
}

// writeANSIEscape writes one $'...' escape, given the text after its backslash, and returns how many
// characters it used. Browsers write ! and non-ASCII characters as \u0021 in this form.
func writeANSIEscape(out *strings.Builder, in []rune) int {
	switch in[0] {
	case 'n':
		out.WriteRune('\n')
	case 'r':
		out.WriteRune('\r')
	case 't':
		out.WriteRune('\t')
	case 'u', 'x':
		digits := map[rune]int{'u': 4, 'x': 2}[in[0]]
		value, used := rune(0), 0
		for used < digits && used+1 < len(in) {
			d := strings.IndexRune("0123456789abcdef", []rune(strings.ToLower(string(in[used+1])))[0])
			if d < 0 {
				break
			}
			value = value*16 + rune(d)
			used++
		}
		if used == 0 {
			out.WriteRune(in[0])
			return 1
		}
		out.WriteRune(value)
		return used + 1
	default:
		out.WriteRune(in[0])
	}
	return 1
}
