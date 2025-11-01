#!/bin/bash

# US IP Whitelist Script
# This script creates a firewall whitelist allowing only traffic from US IP addresses
# It downloads official IP ranges for the US and blocks all other traffic
#
# Usage: ./whitelist_us.sh [-p PORT]
#   -p PORT    Specify port number to restrict (optional, default: all ports)

# Exit on any error for safety
#set -e

# --- GLOBAL VARIABLES ---
PORT_RESTRICTION=""
SPECIFIC_PORT=""

# --- ARGUMENT PARSING ---
show_usage() {
    echo "Usage: $0 [-p PORT] [-h]"
    echo ""
    echo "Options:"
    echo "  -p PORT    Restrict rules to specific port (e.g., -p 22 for SSH only)"
    echo "  -h         Show this help message"
    echo ""
    echo "Examples:"
    echo "  $0              # Block all non-US traffic on all ports"
    echo "  $0 -p 22        # Block non-US traffic only on port 22 (SSH)"
    echo "  $0 -p 80        # Block non-US traffic only on port 80 (HTTP)"
    echo "  $0 -p 443       # Block non-US traffic only on port 443 (HTTPS)"
}

# Parse command line arguments
while getopts "p:h" opt; do
    case $opt in
        p)
            if [[ "$OPTARG" =~ ^[0-9]+$ ]] && [ "$OPTARG" -ge 1 ] && [ "$OPTARG" -le 65535 ]; then
                SPECIFIC_PORT="$OPTARG"
                PORT_RESTRICTION="-p tcp --dport $SPECIFIC_PORT"
                echo "Will restrict rules to port $SPECIFIC_PORT"
            else
                echo "Error: Invalid port number '$OPTARG'. Must be 1-65535."
                exit 1
            fi
            ;;
        h)
            show_usage
            exit 0
            ;;
        \?)
            echo "Invalid option: -$OPTARG" >&2
            show_usage
            exit 1
            ;;
        :)
            echo "Option -$OPTARG requires an argument." >&2
            show_usage
            exit 1
            ;;
    esac
done

shift $((OPTIND-1))

# --- FUNCTIONS ---

# Function to download and prepare IP ranges for IPv4 or IPv6
# Usage: download_ip_ranges <V4|V6>
download_ip_ranges() {
    local ip_version="$1"
    
    if [[ "$ip_version" != "V4" && "$ip_version" != "V6" ]]; then
        echo "Error: Invalid IP version. Use 'V4' or 'V6'"
        return 1
    fi
    
    if [[ "$ip_version" == "V4" ]]; then
        local zone_file="us_ipv4.zone"
        local url="http://www.ipdeny.com/ipblocks/data/countries/us.zone"
        local localhost_addr="127.0.0.0/8"
        echo "--- Downloading US IPv4 IP Ranges + RFC 1918 Private Networks ---"
    else
        local zone_file="us_ipv6.zone"
        local url="http://www.ipdeny.com/ipv6/ipaddresses/blocks/us.zone"
        local localhost_addr="::1"
        echo "--- Downloading US IPv6 IP Ranges + Private Networks ---"
    fi
    
    # Remove existing zone file if it exists
    [[ -f "$zone_file" ]] && rm "$zone_file"
    
    echo "Downloading IP ranges from ipdeny.com..."
    # Download IP address blocks with error handling
    if ! wget -q -O "$zone_file" "$url"; then
        echo "Error: Failed to download $ip_version IP ranges from $url"
        return 1
    fi
    
    # Verify the download was successful and file is not empty
    if [[ ! -s "$zone_file" ]]; then
        echo "Error: Downloaded $zone_file is empty or invalid"
        return 1
    fi
    
    # Add localhost/loopback and RFC 1918 private addresses to ensure local connections still work
    echo "$localhost_addr" >> "$zone_file"
    
    # Add RFC 1918 private network ranges
    if [[ "$ip_version" == "V4" ]]; then
        # IPv4 RFC 1918 private address ranges
        echo "10.0.0.0/8" >> "$zone_file"        # Class A private network
        echo "172.16.0.0/12" >> "$zone_file"     # Class B private networks  
        echo "192.168.0.0/16" >> "$zone_file"    # Class C private networks
        # Additional IPv4 special-use addresses
        echo "169.254.0.0/16" >> "$zone_file"    # Link-local addresses (APIPA)
        echo "224.0.0.0/4" >> "$zone_file"       # Multicast addresses
    else
        # IPv6 RFC 1918 equivalent and special-use addresses
        echo "fc00::/7" >> "$zone_file"          # Unique local addresses (ULA) - IPv6 equivalent of RFC 1918
        echo "fe80::/10" >> "$zone_file"         # Link-local addresses
        echo "ff00::/8" >> "$zone_file"          # Multicast addresses
        echo "::ffff:0:0/96" >> "$zone_file"     # IPv4-mapped IPv6 addresses
    fi
    
    echo "Added private/local network ranges to ensure internal connectivity"
    
    # Clean and deduplicate file (remove empty lines, sort, and remove duplicates)
    echo "Cleaning and deduplicating $zone_file..."
    local temp_file="${zone_file}_clean.tmp"
    if sort "$zone_file" | uniq | grep -v '^[[:space:]]*$' > "$temp_file"; then
        mv "$temp_file" "$zone_file"
        local line_count
        line_count=$(wc -l < "$zone_file")
        echo "$ip_version IP ranges processed: $line_count unique entries"
    else
        echo "Error: Failed to clean $zone_file"
        [[ -f "$temp_file" ]] && rm "$temp_file"
        return 1
    fi
    
    return 0
}

# Function to verify downloaded zone files
verify_zone_files() {
    echo "--- Verifying Downloaded Zone Files ---"
    
    for version in "V4" "V6"; do
        if [[ "$version" == "V4" ]]; then
            local zone_file="us_ipv4.zone"
        else
            local zone_file="us_ipv6.zone"
        fi
        
        if [[ ! -f "$zone_file" ]]; then
            echo "Error: $zone_file not found"
            return 1
        fi
        
        local line_count
        line_count=$(wc -l < "$zone_file")
        echo "$version zone file: $zone_file has $line_count lines"
        
        # Show first few lines
        echo "First 3 lines of $zone_file:"
        head -3 "$zone_file"
        echo ""
    done
}

# Function to create and populate ipset for IPv4 or IPv6
# Usage: create_ipset <V4|V6>
create_ipset() {
    local ip_version="$1"
    
    if [[ "$ip_version" != "V4" && "$ip_version" != "V6" ]]; then
        echo "Error: Invalid IP version. Use 'V4' or 'V6'"
        return 1
    fi
    
    if [[ "$ip_version" == "V4" ]]; then
        local ipset_name="allow_us_ipv4"
        local zone_file="us_ipv4.zone"
        local family="inet"
        local maxelem="80000"
        echo "--- Creating IPv4 IP Set ---"
    else
        local ipset_name="allow_us_ipv6"
        local zone_file="us_ipv6.zone"
        local family="inet6"
        local maxelem="800000"
        echo "--- Creating IPv6 IP Set ---"
    fi
    
    # Check if ipset already exists and flush (remove all values) it to start fresh otherwise create it
    if ipset list "$ipset_name" &>/dev/null; then
        echo "Flushing existing ipset: $ipset_name"
        sudo ipset flush "$ipset_name"
    else
        # Create a new ipset for US IP addresses
        echo "Creating ipset: $ipset_name (family: $family, maxelem: $maxelem)"
        sudo ipset create "$ipset_name" hash:net family "$family" maxelem "$maxelem"
    fi
    
    
    # Verify zone file exists
    if [[ ! -f "$zone_file" ]]; then
        echo "Error: Zone file $zone_file not found"
        return 1
    fi
    
    echo "--- Populating $ip_version IP Set ---"
    
 
    
    # Read each IP range from the file and add to ipset
    local count=0
    local success_count=0
    
    while IFS= read -r ip || [[ -n "$ip" ]]; do
        # Skip empty lines or lines with just whitespace
        if [[ -z "${ip// }" ]]; then
            continue
        fi
        
        # Add each IP range/CIDR block to the ipset
        # Use -exist flag to ignore "already exists" errors for duplicates
        if sudo ipset add "$ipset_name" "$ip" -exist 2>/dev/null; then
            ((success_count++))
        else
            # Debug: show failed additions for first few attempts
            if (( count < 10 )); then
                echo "Failed to add IP: $ip"
            fi
        fi
        ((count++))
        
        # Print progress every 100 IP ranges to monitor progress
        if (( count % 100 == 0 )); then
            echo "$count IP ranges processed, $success_count successfully added to $ipset_name"
        fi
    done < "$zone_file"
    
    # Re-enable exit on error
   
    
    echo "$ip_version processing complete: $count total processed, $success_count unique IPs added to $ipset_name"
    
    # Check if we actually added any IPs
    if (( success_count == 0 )); then
        echo "Warning: No IPs were successfully added to $ipset_name"
        echo "Zone file content sample:"
        head -5 "$zone_file"
        return 1
    fi
    
    return 0
}

# Function to apply firewall rules
apply_firewall_rules() {
    echo "--- Applying Firewall Rules ---"
    
    if [[ -n "$SPECIFIC_PORT" ]]; then
        echo "WARNING: This will block ALL non-US traffic on port $SPECIFIC_PORT!"
        echo "Other ports will remain unaffected."
    else
        echo "WARNING: This will block ALL non-US traffic on ALL ports including legitimate services!"
    fi
    
    # Build the rule components
    local ipv4_rule="INPUT 1 $PORT_RESTRICTION -m set ! --match-set allow_us_ipv4 src -j DROP"
    local ipv6_rule="INPUT 1 $PORT_RESTRICTION -m set ! --match-set allow_us_ipv6 src -j DROP"
    
    # Remove any existing rules first (ignore errors if they don't exist)
    echo "Removing any existing US whitelist rules..."
    if [[ -n "$SPECIFIC_PORT" ]]; then
        sudo iptables -D INPUT "$PORT_RESTRICTION" -m set ! --match-set allow_us_ipv4 src -j DROP 2>/dev/null || true
        sudo ip6tables -D INPUT "$PORT_RESTRICTION" -m set ! --match-set allow_us_ipv6 src -j DROP 2>/dev/null || true
    else
        sudo iptables -D INPUT -m set ! --match-set allow_us_ipv4 src -j DROP 2>/dev/null || true
        sudo ip6tables -D INPUT -m set ! --match-set allow_us_ipv6 src -j DROP 2>/dev/null || true
    fi
    
    # Apply IPv4 firewall rule at position 1 (top of the chain)
    if [[ -n "$SPECIFIC_PORT" ]]; then
        echo "Applying IPv4 firewall rule for port $SPECIFIC_PORT at top of INPUT chain..."
    else
        echo "Applying IPv4 firewall rule for all ports at top of INPUT chain..."
    fi
    sudo iptables -I "$ipv4_rule"
    
    # Apply IPv6 firewall rule at position 1 (top of the chain) 
    if [[ -n "$SPECIFIC_PORT" ]]; then
        echo "Applying IPv6 firewall rule for port $SPECIFIC_PORT at top of INPUT chain..."
    else
        echo "Applying IPv6 firewall rule for all ports at top of INPUT chain..."
    fi
    sudo ip6tables -I "$ipv6_rule"
    
    echo "Firewall rules applied successfully!"
    echo "Rules are now at the top of the INPUT chain for highest priority"
    
    # Verify the rules were added correctly
    echo ""
    echo "Verifying IPv4 rules (top 3):"
    sudo iptables -L INPUT -n --line-numbers | head -5
    
    echo ""
    echo "Verifying IPv6 rules (top 3):"
    sudo ip6tables -L INPUT -n --line-numbers | head -5
    
    echo ""
    if [[ -n "$SPECIFIC_PORT" ]]; then
        echo "Only US IP addresses can now connect to port $SPECIFIC_PORT on this system"
        echo "Other ports remain unaffected by these rules"
        echo ""
        echo "To remove these rules later:"
        echo "  sudo iptables -D INPUT $PORT_RESTRICTION -m set ! --match-set allow_us_ipv4 src -j DROP"
        echo "  sudo ip6tables -D INPUT $PORT_RESTRICTION -m set ! --match-set allow_us_ipv6 src -j DROP"
    else
        echo "Only US IP addresses can now connect to this system on all ports"
        echo ""
        echo "To remove these rules later:"
        echo "  sudo iptables -D INPUT -m set ! --match-set allow_us_ipv4 src -j DROP"
        echo "  sudo ip6tables -D INPUT -m set ! --match-set allow_us_ipv6 src -j DROP"
    fi
}

# --- MAIN EXECUTION ---

# Install required dependencies for iptables, ipset, and wget
echo "Installing dependencies..."
sudo apt update && sudo apt install -y ipset wget iptables

# Download IP ranges for both IPv4 and IPv6
download_ip_ranges "V4"
download_ip_ranges "V6"

# Verify the downloaded files
verify_zone_files

# Create and populate ipsets
create_ipset "V4"
create_ipset "V6"

# Apply firewall rules
apply_firewall_rules

echo ""
echo "US IP whitelist setup complete!"
if [[ -n "$SPECIFIC_PORT" ]]; then
    echo "System is now configured to only accept traffic from US IP addresses on port $SPECIFIC_PORT."
    echo "All other ports remain unaffected."
else
    echo "System is now configured to only accept traffic from US IP addresses on all ports."
fi
