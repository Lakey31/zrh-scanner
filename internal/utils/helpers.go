package utils

import (
	"net"
	"strconv"
	"strings"
)

// ParseIPRange parses CIDR or IP range into individual IPs
func ParseIPRange(input string) ([]string, error) {
	var ips []string

	// Check if CIDR
	if strings.Contains(input, "/") {
		ip, ipnet, err := net.ParseCIDR(input)
		if err != nil {
			return nil, err
		}
		for ip := ip.Mask(ipnet.Mask); ipnet.Contains(ip); incIP(ip) {
			ips = append(ips, ip.String())
		}
		return ips, nil
	}

	// Check if range (192.168.1.1-192.168.1.100)
	if strings.Contains(input, "-") {
		parts := strings.Split(input, "-")
		start := net.ParseIP(strings.TrimSpace(parts[0]))
		end := net.ParseIP(strings.TrimSpace(parts[1]))
		for !start.Equal(end) {
			ips = append(ips, start.String())
			incIP(start)
		}
		ips = append(ips, end.String())
		return ips, nil
	}

	// Single IP
	ips = append(ips, input)
	return ips, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// ParsePorts parses port string like "80,443,8080-8090"
func ParsePorts(input string) ([]int, error) {
	var ports []int
	parts := strings.Split(input, ",")

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			rangeParts := strings.Split(part, "-")
			start, _ := strconv.Atoi(rangeParts[0])
			end, _ := strconv.Atoi(rangeParts[1])
			for i := start; i <= end; i++ {
				ports = append(ports, i)
			}
		} else {
			p, _ := strconv.Atoi(part)
			ports = append(ports, p)
		}
	}
	return ports, nil
}

// IsValidIP checks if string is valid IP
func IsValidIP(ip string) bool {
	return net.ParseIP(ip) != nil
}

// TruncateString truncates string to max length
func TruncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
