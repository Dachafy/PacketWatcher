import sys
import os
from analyze import PacketAnalyzer
from loggings import Logger
from capture import StartCapture

def clear_console():
    # to clear the terminal
        # for windows
        if os.name == "nt":
            os.system('cls')
        else:
            # for mac/linux
            os.system('clear')

def display_header():
    # clear the console first
    clear_console()

    header = """
 .S_sSSs     .S_SSSs      sSSs   .S    S.     sSSs  sdSS_SSSSSSbs   .S     S.    .S_SSSs    sdSS_SSSSSSbs    sSSs   .S    S.     sSSs   .S_sSSs    
.SS~YS%%b   .SS~SSSSS    d%%SP  .SS    SS.   d%%SP  YSSS~S%SSSSSP  .SS     SS.  .SS~SSSSS   YSSS~S%SSSSSP   d%%SP  .SS    SS.   d%%SP  .SS~YS%%b   
S%S   `S%b  S%S   SSSS  d%S'    S%S    S&S  d%S'         S%S       S%S     S%S  S%S   SSSS       S%S       d%S'    S%S    S%S  d%S'    S%S   `S%b  
S%S    S%S  S%S    S%S  S%S     S%S    d*S  S%S          S%S       S%S     S%S  S%S    S%S       S%S       S%S     S%S    S%S  S%S     S%S    S%S  
S%S    d*S  S%S SSSS%S  S&S     S&S   .S*S  S&S          S&S       S%S     S%S  S%S SSSS%S       S&S       S&S     S%S SSSS%S  S&S     S%S    d*S  
S&S   .S*S  S&S  SSS%S  S&S     S&S_sdSSS   S&S_Ss       S&S       S&S     S&S  S&S  SSS%S       S&S       S&S     S&S  SSS&S  S&S_Ss  S&S   .S*S  
S&S_sdSSS   S&S    S&S  S&S     S&S~YSSY%b  S&S~SP       S&S       S&S     S&S  S&S    S&S       S&S       S&S     S&S    S&S  S&S~SP  S&S_sdSSS   
S&S~YSSY    S&S    S&S  S&S     S&S    `S%  S&S          S&S       S&S     S&S  S&S    S&S       S&S       S&S     S&S    S&S  S&S     S&S~YSY%b   
S*S         S*S    S&S  S*b     S*S     S%  S*b          S*S       S*S     S*S  S*S    S&S       S*S       S*b     S*S    S*S  S*b     S*S   `S%b  
S*S         S*S    S*S  S*S.    S*S     S&  S*S.         S*S       S*S  .  S*S  S*S    S*S       S*S       S*S.    S*S    S*S  S*S.    S*S    S%S  
S*S         S*S    S*S   SSSbs  S*S     S&   SSSbs       S*S       S*S_sSs_S*S  S*S    S*S       S*S        SSSbs  S*S    S*S   SSSbs  S*S    S&S  
S*S         SSS    S*S    YSSP  S*S     SS    YSSP       S*S       SSS~SSS~S*S  SSS    S*S       S*S         YSSP  SSS    S*S    YSSP  S*S    SSS  
SP                 SP           SP                       SP                            SP        SP                       SP           SP          
Y                  Y            Y                        Y                             Y         Y                        Y            Y           
                                                                                                                         

"""
    # printing the header
    print(header)

def handle_threshold(analyzer):
    clear_console()

    print("--- UPDATE ANALYZER THRESHOLD ---")

    # 1. Traffic threshold
    try:
        current_t = analyzer.threshold_per_sec
        new_t = input(f"New Traffic alert (Current: {current_t} PPS, enter 0 to skip): ").strip()
        # change the threshold to the new threshold
        if new_t != '0' and new_t:
            new_t = int(new_t)
            if analyzer.set_traffic_threshold(new_t):
                print(f"[*] Success! Traffic threshold set to {new_t} PPS.")
            else:
                print(f"[!] Error! Invalid value. Must e positive integer.")

    except ValueError:
        print("[!] Error! Invalid input. Must be a whole number.")
    
    # 2. Port Scan Threshold
    try:
        current_p = analyzer.scan_threshold_ports
        new_p = input(f"New Port Scan Threshold (Current: {current_p} PPS, enter 0 to skip): ").strip()
        if new_p != '0' and new_p:
            new_p = int(new_p)
            if analyzer.set_port_scan_threshold(new_p):
                print(f"[*] Success! Port Scan Threshold set to {new_p} ports.")
            else:
                print("[!] Error! Invalid value. Must be a positive number.")

    except ValueError:
        print("[!] Error! Invalid value. Must be whole number.")

    # 3. Host Sweep Threshold
    try:
        current_h = analyzer.scan_threshold_hosts
        new_h = input(f"New Host Sweep threshold (Current: {current_h} hosts, enter 0 to skip): ").strip()
        if new_h != '0' and new_h:
            new_h = int(new_h)
            if analyzer.set_host_sweep_thrshold(new_h):
                print(f"[*] Success! Host Sweep Threshold set to {new_h} hosts.")
            else:
                print("[!] Error! Invalid value. Must be positive.")

    except ValueError:
        print("[!] Error! Invalid value. Must be whole number.")

    input("\nPress Enter to return to the main menu...")

def main():
    analyzer = PacketAnalyzer()
    logger = Logger()
    capture = StartCapture(analyzer, logger)

    while True:
        display_header()
        print("MENU: ")
        print("1. Start Live Capture")
        print("2. Manage Saved Scans")
        print("3. View Current Threshold")
        print("4. Change Thresholds")
        print("5. Exit")
        choice = input("Enter choice: ").strip()

        if choice == "1":
            clear_console()
            print("--- Live Capturing Setup ---")
            proto = input("Enter protocol to filter (TCP/UDP/ICMP/ARP/ALL): ").strip()
            if not proto:
                proto = "ALL"

            try:
                c_input = input("Number of packets to capture (0 for unlimited): ").strip()
                count = int(c_input) if c_input else 0
            except ValueError:
                print("[!] Invalid value. Defaulting to 0.")
                count = 0
            
            capture.start_capture(packet_count = count, protocol_filter = proto)

            stats = analyzer.get_statistics()
            print("\n--- Protocol Counts ---")
            for k, v in stats.items():
                print(f"{k}: {v}")

            save = input("\nSave this scan? (Y/N): ").strip().lower()

            if save == "y":
                logger.save_scan(capture.captured_reports, capture.suspicious_reports, stats)

            elif save == "n":
                print("[-] Scan discarded.")
            
            else:
                print("[!] Error! Invalid choice.")
            
            input("\nPress Enter to return to the main menu...")
        
        elif choice == "2":
            while True:
                clear_console()
                print("--- LOG MANAGER ---")
                print("[L] List scans")
                print("[V] View scan")
                print("[S] View suspicious")
                print("[D] Delete scan")
                print("[B] Back to Main Menu")
                
                opt = input("Choice: ").strip().upper()
                
                if opt == "L":
                    logger.list_scans()
                    input("Press Enter to continue...")
                elif opt == "V":
                    sid = input("Enter Scan ID to view: ")
                    logger.view_scan(sid)
                    input("Press Enter to continue...")
                elif opt == "S":
                    sid = input("Enter Scan ID to view suspicious logs: ")
                    logger.view_suspicious(sid)
                    input("Press Enter to continue...")
                elif opt == "D":
                    sid = input("Enter Scan ID to delete: ")
                    logger.delete_scan(sid)
                    input("Press Enter to continue...")
                elif opt == "B" or opt == "Q":
                    break
                else:
                    print("Invalid option.")

        elif choice == "3":
            clear_console()
            print("--- ANALYZER THRESHOLDS ---")
            print(f"High Traffic Alert: {analyzer.get_threshold()} packets per second (PPS)")
            print(f"Port Scan Alert: {analyzer.scan_threshold_ports} distinct destination ports in {analyzer.scan_detection_window} seconds")
            print(f"Host Sweep Alert: {analyzer.scan_threshold_hosts} distinct destination hosts in {analyzer.scan_detection_window} seconds")
            
            input("\nPress Enter to return to the main menu...")
            
        elif choice == "4":
            handle_threshold(analyzer)
            
        elif choice == "5":
            clear_console()
            print("Exiting.")
            sys.exit()
        else:
            print("Invalid choice.")
            input("Press Enter to continue...")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nProgram Interrupted. Exiting...")


    