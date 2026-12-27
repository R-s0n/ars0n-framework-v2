package pkg

import "flag"

// lines is a flag that may be given more than once, one line per value. WCVS keeps only the last
// --setcookies, --setheaders and --setparameters, so a scan with two cookies sent one of them.
// readFile splits the lines again.
type lines struct{ text *string }

func (l lines) String() string { return "" }

func (l lines) Set(value string) error {
	if *l.text != "" {
		*l.text += "\n"
	}
	*l.text += value
	return nil
}

func appendLines(options *[]FlagStruct, text *string, longFlag, shortFlag, _, description string) {
	flag.Var(lines{text}, longFlag, "")
	flag.Var(lines{text}, shortFlag, "")
	*options = append(*options, FlagStruct{LongFlag: longFlag, ShortFlag: shortFlag, Description: description})
}
