package applyrules

import "slices"

type RuleData map[string][]Rule

func (r RuleData) Has(rule Rule) bool {
	for ip := range r {
		if slices.ContainsFunc(r[ip], rule.Is) {
			return true
		}
	}
	return false
}

func (r RuleData) HasPort(port uint16) bool {
	for ip := range r {
		if slices.ContainsFunc(r[ip], func(r Rule) bool {
			return r.Port == port
		}) {
			return true
		}
	}
	return false
}

type Rule struct {
	Port     uint16
	Protocol string
}

func (x Rule) Is(y Rule) bool {
	return x.Port == y.Port && x.Protocol == y.Protocol
}
