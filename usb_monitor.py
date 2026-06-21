import time
import os
from datetime import datetime

# ============================================
# CONFIGURATION
# ============================================

# Allowlist - Trusted USB devices
ALLOWLIST = [
    {
        "vendor_id": "0951",
        "product_id": "1666",
        "serial": "KNGTN12345",
        "name": "Kingston DataTraveler",
        "owner": "IT Department"
    },
    {
        "vendor_id": "0781",
        "product_id": "5567",
        "serial": "SNDSK67890",
        "name": "SanDisk Cruzer Blade",
        "owner": "Manager"
    }
]

# Blocklist - Known bad USB devices
BLOCKLIST = [
    {
        "vendor_id": "1234",
        "product_id": "5678",
        "name": "BadUSB Device"
    },
    {
        "vendor_id": "DEAD",
        "product_id": "BEEF",
        "name": "USB Rubber Ducky"
    }
]

# Test devices for simulation
TEST_DEVICES = [
    {
        "vendor_id": "0951",
        "product_id": "1666",
        "serial": "KNGTN12345",
        "name": "Kingston DataTraveler"
    },
    {
        "vendor_id": "1234",
        "product_id": "5678",
        "serial": "FAKE99999",
        "name": "BadUSB Device"
    },
    {
        "vendor_id": "0781",
        "product_id": "5567",
        "serial": "SNDSK67890",
        "name": "SanDisk Cruzer Blade"
    },
    {
        "vendor_id": "ABCD",
        "product_id": "9999",
        "serial": "NEW11111",
        "name": "Mystery USB Device"
    },
    {
        "vendor_id": "DEAD",
        "product_id": "BEEF",
        "serial": "HACK777",
        "name": "USB Rubber Ducky"
    }
]

# ============================================
# FILE AUDIT SYSTEM
# ============================================

# Simulated file transfer logs
FILE_TRANSFERS = [
    {"filename": "report.pdf", "size": "2.4 MB", "action": "COPIED", "direction": "PC -> USB"},
    {"filename": "database.xlsx", "size": "15.7 MB", "action": "COPIED", "direction": "PC -> USB"},
    {"filename": "virus.exe", "size": "800 KB", "action": "DELETED", "direction": "USB -> PC"},
    {"filename": "passwords.txt", "size": "5 KB", "action": "MODIFIED", "direction": "PC -> USB"},
    {"filename": "project.docx", "size": "1.2 MB", "action": "COPIED", "direction": "USB -> PC"},
]

# ============================================
# LOGGING SYSTEM
# ============================================

LOG_FILE = "usb_audit_log.txt"

def write_log(message, log_type="INFO"):
    """Write a message to the log file with timestamp"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{timestamp}] [{log_type}] {message}\n")

def print_and_log(message, log_type="INFO"):
    """Print to screen AND write to log file"""
    print(message)
    write_log(message, log_type)

# ============================================
# USB SECURITY CHECK FUNCTION
# ============================================

def check_usb_device(device):
    """Check if a USB device is allowed, blocked, or unknown"""
    
    # First: Check blocklist (highest priority)
    for blocked in BLOCKLIST:
        if (device['vendor_id'] == blocked['vendor_id'] and 
            device['product_id'] == blocked['product_id']):
            return "BLOCKED", f"Matches blocklist: {blocked['name']}"
    
    # Second: Check allowlist
    for allowed in ALLOWLIST:
        if (device['vendor_id'] == allowed['vendor_id'] and 
            device['product_id'] == allowed['product_id'] and
            device['serial'] == allowed['serial']):
            return "ALLOWED", f"Authorized: {allowed['owner']}"
    
    # Third: Unknown device = Block (Default Deny Policy)
    return "BLOCKED", "Unknown device - not in allowlist"

# ============================================
# FILE AUDIT FUNCTION
# ============================================

def audit_file_transfers(device_name):
    """Simulate auditing file transfers on USB"""
    print_and_log(f"\n  [AUDIT] Starting file transfer audit for {device_name}...", "AUDIT")
    
    suspicious_count = 0
    
    for transfer in FILE_TRANSFERS:
        log_msg = (f"    File: {transfer['filename']} | "
                   f"Size: {transfer['size']} | "
                   f"Action: {transfer['action']} | "
                   f"Direction: {transfer['direction']}")
        
        print_and_log(log_msg, "FILE")
        
        # Flag suspicious activity
        if transfer['size'] > "10 MB" or transfer['filename'].endswith('.exe'):
            alert = f"    [SUSPICIOUS] Large file or executable detected: {transfer['filename']}"
            print_and_log(alert, "ALERT")
            suspicious_count += 1
    
    print_and_log(f"  [AUDIT] Audit complete. Suspicious files found: {suspicious_count}", "AUDIT")
    return suspicious_count

# ============================================
# REPORT GENERATOR
# ============================================

def generate_report(all_events):
    """Generate final security report"""
    print_and_log("\n" + "=" * 60, "REPORT")
    print_and_log("           USB SECURITY AUDIT REPORT", "REPORT")
    print_and_log("=" * 60, "REPORT")
    
    total = len(all_events)
    allowed = sum(1 for e in all_events if e['decision'] == 'ALLOWED')
    blocked = sum(1 for e in all_events if e['decision'] == 'BLOCKED')
    
    print_and_log(f"\n  Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", "REPORT")
    print_and_log(f"  Total Devices Checked: {total}", "REPORT")
    print_and_log(f"  Allowed: {allowed}", "REPORT")
    print_and_log(f"  Blocked: {blocked}", "REPORT")
    print_and_log(f"  Suspicious Activities: {sum(e['suspicious'] for e in all_events)}", "REPORT")
    
    print_and_log("\n  Device Activity Summary:", "REPORT")
    print_and_log("  " + "-" * 50, "REPORT")
    
    for i, event in enumerate(all_events, 1):
        print_and_log(f"  {i}. {event['name']} - {event['decision']} - {event['reason']}", "REPORT")
    
    print_and_log("\n" + "=" * 60, "REPORT")
    print_and_log("  END OF REPORT", "REPORT")
    print_and_log("=" * 60, "REPORT")

# ============================================
# MAIN PROGRAM
# ============================================

def main():
    """Main program loop"""
    
    # Clear old log file
    if os.path.exists(LOG_FILE):
        os.remove(LOG_FILE)
    
    # Header
    print_and_log("=" * 60)
    print_and_log("    USB DEVICE CONTROL & MONITORING FRAMEWORK")
    print_and_log("=" * 60)
    print_and_log("SIMULATION MODE - Demonstrating all features")
    print_and_log("Press CTRL+C to stop\n")
    
    all_events = []
    device_index = 0
    
    try:
        while True:
            # Select test device
            device = TEST_DEVICES[device_index % len(TEST_DEVICES)]
            
            # --- STEP 1: Detect USB ---
            print_and_log(f"\n{'='*60}")
            print_and_log(f"[EVENT] USB Device Connected")
            print_and_log(f"  Name       : {device['name']}")
            print_and_log(f"  Vendor ID  : {device['vendor_id']}")
            print_and_log(f"  Product ID : {device['product_id']}")
            print_and_log(f"  Serial No  : {device['serial']}")
            
            # --- STEP 2: Security Check ---
            decision, reason = check_usb_device(device)
            
            if decision == "ALLOWED":
                print_and_log(f"  [✓ ALLOWED] {reason}", "SECURITY")
                print_and_log(f"  [ACTION] Device access GRANTED", "SECURITY")
            else:
                print_and_log(f"  [✗ BLOCKED] {reason}", "SECURITY")
                print_and_log(f"  [ACTION] Device access DENIED", "SECURITY")
            
            # --- STEP 3: File Audit (only if allowed) ---
            suspicious = 0
            if decision == "ALLOWED":
                suspicious = audit_file_transfers(device['name'])
            
            # --- STEP 4: Record Event ---
            all_events.append({
                "name": device['name'],
                "vendor_id": device['vendor_id'],
                "product_id": device['product_id'],
                "serial": device['serial'],
                "decision": decision,
                "reason": reason,
                "suspicious": suspicious
            })
            
            print_and_log(f"{'='*60}\n")
            
            # Wait before next device
            time.sleep(3)
            
            # Simulate device removal
            print_and_log(f"[EVENT] USB Device Removed: {device['name']}\n")
            
            device_index += 1
            time.sleep(2)
            
            # Generate report after all devices tested
            if device_index >= len(TEST_DEVICES):
                break
    
    except KeyboardInterrupt:
        print_and_log("\n[SYSTEM] Monitoring stopped by user", "SYSTEM")
    
    # --- STEP 5: Generate Final Report ---
    generate_report(all_events)
    
    print_and_log(f"\n[SYSTEM] Full audit log saved to: {LOG_FILE}", "SYSTEM")
    print_and_log("[SYSTEM] Program completed successfully!", "SYSTEM")

# ============================================
# RUN THE PROGRAM
# ============================================

if __name__ == "__main__":
    main()