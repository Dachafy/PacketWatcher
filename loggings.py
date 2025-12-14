import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")

if not os.path.exists(LOG_DIR):
   os.makedirs(LOG_DIR)

class Logger:
    def __init__(self):
        self.scan_id = self._get_last_id() + 1

    def _get_last_id(self):
        ids = []
        if not os.path.exists(LOG_DIR): 
            return 0
        
        # Adding the scan ID to the file
        for f in os.listdir(LOG_DIR):
            if f.startswith("scan_") and f.endswith(".txt"):
                try:
                    part = f.split("_")[1]
                    num = part.split(".")[0]
                    ids.append(int(num))
                except (IndexError, ValueError):
                    pass
        return max(ids) if ids else 0

    def save_scan(self, reports, suspicious, stats):
        if not reports and not suspicious:
            print("Nothing to save.")
            return

        scan_file = os.path.join(LOG_DIR, f"scan_{self.scan_id}.txt")
        
        try:
            with open(scan_file, "w", encoding="utf-8") as f:
                f.write(f"Scan ID: {self.scan_id}\n")
                f.write("="*40 + "\n\n")
                for r in reports:
                    f.write(r + "\n")
                
                f.write("\n" + "="*40 + "\n")
                f.write("--- Protocol Summary ---\n")
                for k, v in stats.items():
                    f.write(f"{k}: {v}\n")

            if suspicious:
                susp_file = os.path.join(LOG_DIR, f"suspicious_{self.scan_id}.txt")
                with open(susp_file, "w", encoding="utf-8") as f:
                    for s in suspicious:
                        f.write(s + "\n")
                print(f"\n[+] Saved clean report to: scan_{self.scan_id}.txt")
                print(f"[!] Saved suspicious activity to: suspicious_{self.scan_id}.txt")
            else:
                print(f"\n[+] Saved report to: scan_{self.scan_id}.txt (No suspicious activity found)")

            self.scan_id += 1
            
        except Exception as e:
            print(f"Error saving file: {e}")

    def list_scans(self):
        print("\nSaved Scans:")
        files = sorted([f for f in os.listdir(LOG_DIR) if f.startswith("scan_")])
        if not files:
            print("(No scans found)")
        for f in files:
            print(f" - {f}")

    def view_scan(self, scan_id):
        self._print_file(f"scan_{scan_id}.txt")

    def view_suspicious(self, scan_id):
        self._print_file(f"suspicious_{scan_id}.txt")

    def _print_file(self, filename):
        file_path = os.path.join(LOG_DIR, filename)
        if not os.path.exists(file_path):
            print(f"File not found: {filename}")
            return
        print(f"\n--- VIEWING {filename} ---")
        with open(file_path, "r", encoding="utf-8") as f:
            print(f.read())
        print("--------------------------")

    def delete_scan(self, scan_id):
        deleted = False
        for prefix in ["scan_", "suspicious_"]:
            path = os.path.join(LOG_DIR, f"{prefix}{scan_id}.txt")
            if os.path.exists(path):
                os.remove(path)
                deleted = True
        print("Deleted associated files." if deleted else "Scan ID not found.")