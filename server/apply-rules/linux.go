package applyrules

import (
	"fmt"
	"os/exec"
	"strings"
)

func Apply(targetinterface string, rules RuleData) error {
	/*currentraw, err := exec.Command("/usr/sbin/iptables", "-t", "nat", "-L").CombinedOutput()
	if err != nil {
		return err
	}

	i := bytes.Index(currentraw, []byte("destination"))
	if i < 0 {
		return io.ErrUnexpectedEOF
	}
	currentraw = currentraw[i+len("destination"):]

	i = bytes.Index(currentraw, []byte{'\n'})
	if i < 0 {
		return io.ErrUnexpectedEOF
	}
	// Start reading rules from here
	currentraw = currentraw[i+1:]

	i = bytes.Index(currentraw, []byte("Chain INPUT"))
	if i < 0 {
		return io.ErrUnexpectedEOF
	}
	// And stop reading here
	currentraw = currentraw[:i]

	appliedrules := make(RuleData)

	re := regexp.MustCompile(`DNAT +(tcp|udp) +-- +anywhere +anywhere +(?P<protocol>tcp|udp) dpt:\d+ to:(?P<address>.+:\d+)`)
	for rule := range bytes.SplitSeq(currentraw, []byte{'\n'}) {
		match := re.FindSubmatch(rule)
		if len(match) != 4 {
			return io.ErrUnexpectedEOF
		}
		protocol := match[2]
		address := match[3]
		host, port, err := net.SplitHostPort(string(address))
		if err != nil {
			return err
		}
	}*/

	// POV: flush
	cmd := exec.Command("iptables", "-t", "nat", "-F", "PREROUTING")
	err := cmd.Run()
	if err != nil {
		return err
	}
	for ip := range rules {
		for _, rule := range rules[ip] {
			command := fmt.Sprintf("iptables -t nat -A PREROUTING -i %s -p %s --dport %d -j DNAT --to-destination %s:%d", targetinterface, rule.Protocol, rule.Port, ip, rule.Port)
			split := strings.Split(command, " ")
			cmd := exec.Command(split[0], split[1:]...)
			err := cmd.Run()
			if err != nil {
				return err
			}
		}
	}
	return nil
}
