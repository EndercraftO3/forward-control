package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	applyrules "forward-control/server/apply-rules"
	"forward-control/server/log"
	"forward-control/server/vars"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
)

type Config struct {
	Server struct {
		ListenAddr     string
		DataFile       string
		AllowIPRange   string
		allowIPRange   *net.IPNet
		AllowPortRange [2]uint16
		AllowProtocols []string
		Interface      string
	}
	Client struct {
		PublicKey string
		publickey *rsa.PublicKey
	}
	Admin struct {
		NtfyWarnAddress string
	}
	metadata toml.MetaData
}

func (c Config) MarshalClient() []byte {
	b := make([]byte, 0, 4+(len(c.Server.AllowProtocols)+1)*3)
	b = append(b, byte(len(c.Server.allowIPRange.IP)))
	b = append(b, c.Server.allowIPRange.IP...)
	b = append(b, byte(len(c.Server.allowIPRange.Mask)))
	b = append(b, c.Server.allowIPRange.Mask...)
	b = binary.BigEndian.AppendUint16(b, c.Server.AllowPortRange[0])
	b = binary.BigEndian.AppendUint16(b, c.Server.AllowPortRange[1])
	for _, p := range c.Server.AllowProtocols {
		b = append(b, byte(len(p)))
		b = append(b, p...)
	}
	return b
}

var ErrRuleExists = errors.New("rule already exists")
var ErrNoRule = errors.New("no matching rule found")

type Rules struct {
	sync.Mutex
	applyrules.RuleData
}

func (r *Rules) Marshal() []byte {
	r.Lock()
	defer r.Unlock()
	b := make([]byte, 0, len(r.RuleData)*5*2*2*3*2) // Estimate of 5 rules per ip and 3 letter protocols
	for ip := range r.RuleData {
		b = append(b, byte(len(ip)))
		b = append(b, []byte(ip)...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.RuleData[ip])))
		for i := range r.RuleData[ip] {
			b = binary.BigEndian.AppendUint16(b, r.RuleData[ip][i].Port)
			b = append(b, byte(len(r.RuleData[ip][i].Protocol)))
			b = append(b, r.RuleData[ip][i].Protocol...)
		}
	}
	return b
}

func (r *Rules) Add(ip string, rule applyrules.Rule) error {
	r.Lock()
	defer r.Unlock()
	if r.RuleData.Has(rule) {
		return ErrRuleExists
	}
	r.RuleData[ip] = append(r.RuleData[ip], rule)
	return nil
}

func (r *Rules) Delete(ip string, rule applyrules.Rule) error {
	r.Lock()
	defer r.Unlock()
	if r.RuleData[ip] == nil ||
		!slices.ContainsFunc(r.RuleData[ip], rule.Is) {
		return ErrNoRule
	}
	for i := slices.IndexFunc(r.RuleData[ip], rule.Is); i < len(r.RuleData[ip])-1; i++ {
		r.RuleData[ip][i] = r.RuleData[ip][i+1]
	}
	r.RuleData[ip] = r.RuleData[ip][:len(r.RuleData[ip])-1]
	return nil
}

func (r *Rules) Apply(conf Config) error {
	r.Lock()
	defer r.Unlock()
	return applyrules.Apply(conf.Server.Interface, r.RuleData)
}

func main() {
	fmt.Println("Starting forward-control.")
	log.Info("Main thread", "Reading configuration file from %s\n", vars.ConfigPath)
	conf := new(Config)
	metadata, err := toml.DecodeFile(vars.ConfigPath, &conf)
	if err != nil {
		log.Error("Main thread", "Failure reading/decoding configuration: %s. Exiting.", err)
		os.Exit(1)
	}
	conf.metadata = metadata

	if !metadata.IsDefined("Server", "ListenAddr") {
		log.Warn("Main thread", "Server listen address is not defined, using default (%s).", vars.DefaultListenAddr.String())
		conf.Server.ListenAddr = vars.DefaultListenAddr.String()
	}

	listenaddr, err := net.ResolveTCPAddr("tcp", conf.Server.ListenAddr)
	if err != nil {
		log.Error("Main thread", "Failed to resolve listen address: %s. Exiting.", err)
		os.Exit(1)
	}

	if !metadata.IsDefined("Server", "DataFile") {
		log.Warn("Main thread", "Server data file is not defined, using default (%s).\n", vars.DefaultDataPath)
		conf.Server.DataFile = vars.DefaultDataPath
	}

	if !metadata.IsDefined("Server", "AllowIPRange") {
		log.Error("Main thread", "Server allowed IP range is not defined! Exiting.")
		os.Exit(1)
	}

	_, conf.Server.allowIPRange, err = net.ParseCIDR(conf.Server.AllowIPRange)
	if err != nil {
		log.Error("Main thread", "Failed to parse IP range: %s. Exiting.", err)
		os.Exit(1)
	}

	if !metadata.IsDefined("Server", "AllowPortRange") {
		log.Error("Main thread", "Server allowed port range is not defined! Exiting.")
		os.Exit(1)
	}

	if conf.Server.AllowPortRange[0] > conf.Server.AllowPortRange[1] {
		log.Error("Main thread", "First allowed port is bigger than last allowed port! Exiting.")
		os.Exit(1)
	}

	if !metadata.IsDefined("Server", "AllowProtocols") {
		log.Error("Main thread", "Server allowed port range is not defined! Exiting.")
		os.Exit(1)
	}

	for _, p := range conf.Server.AllowProtocols {
		if !slices.Contains(vars.Protocols, p) {
			log.Error("Main thread", "Unrecognized protocol %s. Exiting.", p)
			os.Exit(1)
		}
	}

	if !metadata.IsDefined("Server", "Interface") {
		log.Error("Main thread", "Server interface is not defined! Exiting.")
		os.Exit(1)
	}

	interfaces, err := net.Interfaces()
	if err != nil {
		log.Error("Main thread", "Failure listing network interfaces: %s. Exiting.", err)
		os.Exit(1)
	}

	if !slices.ContainsFunc(interfaces, func(e net.Interface) bool {
		return e.Name == conf.Server.Interface
	}) {
		log.Error("Main thread", "Interface %s inexistent or unavailable. Exiting.", conf.Server.Interface)
		os.Exit(1)
	}

	if !metadata.IsDefined("Client", "PublicKey") {
		log.Error("Main thread", "Client public key is not defined! Exiting.")
		os.Exit(1)
	}

	keybuf := make([]byte, 1024)
	n, err := base64.NewDecoder(base64.RawStdEncoding, bytes.NewBufferString(conf.Client.PublicKey)).Read(keybuf)
	if err != nil {
		log.Error("Main thread", "Failed to decode base64-encoded public key: %s. Exiting.", err)
		os.Exit(1)
	}
	if n < 8 {
		log.Error("Main thread", "Invalid public key: not enough data. Exiting.")
	}
	conf.Client.publickey = &rsa.PublicKey{
		N: new(big.Int).SetBytes(keybuf[:n-8]),
		E: int(binary.BigEndian.Uint64(keybuf[n-8 : n])),
	}
	// Check valid key
	_, err = rsa.EncryptPKCS1v15(rand.Reader, conf.Client.publickey, []byte{0, 0, 0, 0})
	if err != nil {
		log.Error("Main thread", "Invalid public key: encryption test failed with %s. Exiting.", err)
		os.Exit(1)
	}

	datafile, err := os.OpenFile(conf.Server.DataFile, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		log.Error("Main thread", "Failed to open data file: %s. Exiting.", err)
		os.Exit(1)
	}
	defer datafile.Close()

	datafile.Seek(0, 0)
	rawruledata, err := io.ReadAll(datafile)
	if err != nil {
		log.Error("Main thread", "Failed to data from rule data file after %d bytes. Exiting.", len(rawruledata))
		os.Exit(1)
	}

	ruledata := make(applyrules.RuleData)

	_, err = toml.Decode(string(rawruledata), &ruledata)
	if err != nil {
		log.Error("Main thread", "Failed to decode rule data from file: %s. Exiting.", err)
		os.Exit(1)
	}

	for ip := range ruledata {
		if net.ParseIP(ip) == nil {
			log.Warn("Main thread", "Couldn't decode IP %s, removing.", ip)
			delete(ruledata, ip)
		}
		for i := 0; i < len(ruledata[ip]); i++ {
			if ruledata[ip][i].Port < conf.Server.AllowPortRange[0] || ruledata[ip][i].Port > conf.Server.AllowPortRange[1] {
				log.Warn("Main thread", "Rule %d for IP %s allows a port out of the allowed range, removing.", i, ip)
				ruledata[ip] = append(ruledata[ip][:i], ruledata[ip][i+1:]...)
				i--
			}
		}
	}

	/*ruledata["10.66.66.2"] = []applyrules.Rule{
		{
			Port:     40004,
			Protocol: "udp",
		},
		{
			Port:     40005,
			Protocol: "tcp",
		},
	}*/

	encoder := toml.NewEncoder(datafile)
	datafile.Seek(0, 0)
	datafile.Truncate(0)
	err = encoder.Encode(ruledata)
	if err != nil {
		log.Error("Main thread", "Error encoding updated rule data to TOML: %s. Exiting.", err)
		os.Exit(1)
	}

	rules := &Rules{RuleData: ruledata}

	l, err := net.ListenTCP("tcp", listenaddr)
	if err != nil {
		log.Error("Main thread", "Error listening on %s: %s. Exiting.", listenaddr.String(), err)
		os.Exit(1)
	}
	defer l.Close()

	for {
		log.Info("Main thread", "Waiting for new connection...")
		c, err := l.AcceptTCP()
		if err != nil {
			log.Error("Main thread", "Error accepting next connection: %s. Exiting.", err)
			os.Exit(1)
		}
		log.Info("Main thread", "Connection from %s", c.RemoteAddr().String())

		go Handle(c, *conf, rules)
	}
}

func Handle(c *net.TCPConn, config Config, rules *Rules) {
	defer c.Close()

	key := make([]byte, 32)
	rand.Read(key)
	enckey, err := rsa.EncryptPKCS1v15(rand.Reader, config.Client.publickey, key)
	if err != nil {
		log.Error("Connection handler", "Failed to encrypt symmetric key: %s. Exiting.", err)
		os.Exit(1)
	}

	_, err = c.Write(enckey)
	if err != nil {
		log.Warn("Connection handler", "Failed to write encrypted symmetric key to %s", c.RemoteAddr().String())
		return
	}

	log.Info("Connection handler", "Sent key to %s", c.RemoteAddr().String())

	block, err := aes.NewCipher(key)
	if err != nil {
		log.Error("Connection handler", "Could not create cipher block from key: %s. Exiting.", err)
		os.Exit(1)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		log.Error("Connection handler", "Failed to create GCM cipher from block: %s. Exiting.", err)
		os.Exit(1)
	}

	// Wait for order (list, add, delete...)

	buf := make([]byte, 2048)
	decrypted := make([]byte, 2048)
	for {
		n, err := c.Read(buf)
		if err != nil {
			log.Warn("Connection handler", "Failed to read data from %s: %s", c.RemoteAddr().String(), err)
			return
		}
		//log.Info("Connection handler", "Read %d bytes from %s", n, c.RemoteAddr().String())

		if n < aead.NonceSize() {
			log.Warn("Connection handler", "Invalid message length from %s", c.RemoteAddr().String())
			return
		}

		decrypted = decrypted[:0]
		decrypted, err = aead.Open(decrypted, buf[:aead.NonceSize()], buf[aead.NonceSize():n], nil)

		if err != nil {
			log.Warn("Connection handler", "Failed to decrypt message from %s: %s", c.RemoteAddr().String(), err)
			return
		}

		b := bytes.NewReader(decrypted)

		order := make([]byte, 1)
		_, err = b.Read(order)
		if err != nil {
			log.Warn("Connection handler", "Failed to read order from %s: %s", c.RemoteAddr().String(), err)
			return
		}

		const (
			OrderList   = byte(iota) // List current rules and configuration in effect
			OrderAdd                 // Add a rule
			OrderDelete              // Delete a rule
			OrderApply               // Apply rules to configurations
			Close       = byte(255)  // Close connection
		)

		switch order[0] {
		case OrderList:
			{
				log.Info("Connection handler", "List order from %s", c.RemoteAddr().String())
				cm := config.MarshalClient()

				b := slices.Concat(binary.BigEndian.AppendUint16(nil, uint16(len(cm))), cm, rules.Marshal())
				nonce := make([]byte, aead.NonceSize())
				rand.Read(nonce)
				nencrypted := slices.Concat(nonce, aead.Seal(nil, nonce, b, nil))
				_, err := c.Write(nencrypted)
				if err != nil {
					log.Warn("Connection handler", "Failed to write rules and configuration data to %s: %s", c.RemoteAddr().String(), err)
					return
				}
				//log.Info("Connection handler", "Wrote rules and configuration data to %s", c.RemoteAddr().String())
			}
		case OrderAdd:
			{
				log.Info("Connection handler", "Add rule order from %s", c.RemoteAddr().String())
				hostlen := make([]byte, 2)
				n, err := b.Read(hostlen)
				if n < 2 && err == nil {
					err = io.ErrUnexpectedEOF
				}
				if err != nil {
					log.Warn("Connection handler", "Adding rule: Failed to read host length from data from %s: %s", c.RemoteAddr().String(), err)
					return
				}

				host := make([]byte, binary.BigEndian.Uint16(hostlen))
				n, err = b.Read(host)
				if n < int(binary.BigEndian.Uint16(hostlen)) && err == nil {
					err = io.ErrUnexpectedEOF
				}
				if err != nil {
					log.Warn("Connection handler", "Adding rule: Failed to read host from data from %s: %s", c.RemoteAddr().String(), err)
					return
				}

				port := make([]byte, 2)
				n, err = b.Read(port)
				if n < 2 && err == nil {
					err = io.ErrUnexpectedEOF
				}
				if err != nil {
					log.Warn("Connection handler", "Adding rule: Failed to read port from data from %s: %s", c.RemoteAddr().String(), err)
					return
				}

				protlen, err := b.ReadByte()
				if err != nil {
					log.Warn("Connection handler", "Adding rule: Failed to read protocol length from data from %s: %s", c.RemoteAddr().String(), err)
					return
				}

				protocol := make([]byte, protlen)
				n, err = b.Read(protocol)
				if n < int(protlen) && err == nil {
					err = io.ErrUnexpectedEOF
				}
				if err != nil {
					log.Warn("Connection handler", "Adding rule: Failed to read protocol from data from %s: %s", c.RemoteAddr().String(), err)
					return
				}

				p := binary.BigEndian.Uint16(port)

				if config.Server.AllowPortRange[0] > p || p > config.Server.AllowPortRange[1] {
					log.Warn("Connection handler", "Adding rule: Attempt from %s to add port [%d] outside allowed range, rejecting.", c.RemoteAddr().String(), p)
					continue
				}

				if !slices.Contains(config.Server.AllowProtocols, string(protocol)) {
					log.Warn("Connection handler", "Adding rule: Attempt from %s to add a rule with a protocol not explicitely allowed, rejecting.", c.RemoteAddr().String())
					continue
				}

				rule := applyrules.Rule{
					Port:     p,
					Protocol: string(protocol),
				}

				err = rules.Add(string(host), rule)
				if err != nil {
					if err == ErrRuleExists {
						log.Warn("Connection handler", "Adding rule: Attempt from %s to add an existing rule, rejecting.", c.RemoteAddr().String())
						continue
					}
					log.Warn("Connection handler", "Adding rule: Failed to add rule from %s: %s", c.RemoteAddr().String(), err)
					continue
				}
			}
		case OrderDelete:
			{
				log.Info("Connection handler", "Delete rule order from %s", c.RemoteAddr().String())
				hostlen := make([]byte, 2)
				n, err := b.Read(hostlen)
				if n < 2 && err == nil {
					err = io.ErrUnexpectedEOF
				}
				if err != nil {
					log.Warn("Connection handler", "Adding rule: Failed to read host length from data from %s: %s", c.RemoteAddr().String(), err)
					return
				}

				host := make([]byte, binary.BigEndian.Uint16(hostlen))
				n, err = b.Read(host)
				if n < int(binary.BigEndian.Uint16(hostlen)) && err == nil {
					err = io.ErrUnexpectedEOF
				}
				if err != nil {
					log.Warn("Connection handler", "Adding rule: Failed to read host from data from %s: %s", c.RemoteAddr().String(), err)
					return
				}

				port := make([]byte, 2)
				n, err = b.Read(port)
				if n < 2 && err == nil {
					err = io.ErrUnexpectedEOF
				}
				if err != nil {
					log.Warn("Connection handler", "Adding rule: Failed to read port from data from %s: %s", c.RemoteAddr().String(), err)
					return
				}

				protlen, err := b.ReadByte()
				if err != nil {
					log.Warn("Connection handler", "Adding rule: Failed to read protocol length from data from %s: %s", c.RemoteAddr().String(), err)
					return
				}

				protocol := make([]byte, protlen)
				n, err = b.Read(protocol)
				if n < int(protlen) && err == nil {
					err = io.ErrUnexpectedEOF
				}
				if err != nil {
					log.Warn("Connection handler", "Adding rule: Failed to read protocol from data from %s: %s", c.RemoteAddr().String(), err)
					return
				}

				err = rules.Delete(string(host), applyrules.Rule{
					Port:     binary.BigEndian.Uint16(port),
					Protocol: string(protocol),
				})
				if err != nil {
					log.Warn("Connection handler", "Adding rule: Failed to add rule from %s: %s", c.RemoteAddr().String(), err)
					continue
				}
			}
		case OrderApply:
			{
				log.Info("Connection handler", "Apply rules order from %s", c.RemoteAddr().String())
				err := rules.Apply(config)
				if err != nil {
					log.Error("Connection handler", "Error applying rules on request from %s: %s\n", c.RemoteAddr().String(), err)
					log.Error("Connection handler", "iptables may be in an inconsistent state.")
					if config.metadata.IsDefined("Admin", "NtfyWarnAddress") {
						log.Error("Connection handler", "The administrator will be notified of this failure.")
						req, _ := http.NewRequest("POST", config.Admin.NtfyWarnAddress,
							strings.NewReader(fmt.Sprintf("forward-control: applying rules to iptables failed: %s", err.Error())))
						req.Header.Set("Title", "Applying rules failed")
						req.Header.Set("Priority", "high")
						req.Header.Set("Tags", "warning")
						res, err := http.DefaultClient.Do(req)
						if err != nil {
							log.Error("Connection handler", "Error notifying administrator: %s\n", err)
						} else {
							res.Body.Close()
						}
						return
					}
				}

			}
		case Close:
			{
				log.Info("Connection handler", "Close connection from %s", c.RemoteAddr().String())
				return
			}
		default:
			{
				log.Warn("Connection handler", "Reading order: Unrecognized order from %s: %d", c.RemoteAddr().String(), order[0])
			}
		}
	}
}
