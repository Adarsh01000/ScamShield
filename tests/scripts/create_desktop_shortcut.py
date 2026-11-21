import os
import sys

def create_shortcut():
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    target_bat = os.path.join(project_root, "Launch_ScamShield_AI.bat")
    
    # User Desktop paths
    desktop_paths = [
        os.path.join(os.environ.get("USERPROFILE", ""), "OneDrive", "Desktop"),
        os.path.join(os.environ.get("USERPROFILE", ""), "Desktop"),
        r"C:\Users\DELL\OneDrive\Desktop",
        r"C:\Users\DELL\Desktop"
    ]
    
    valid_desktops = [p for p in desktop_paths if os.path.exists(p)]
    if not valid_desktops:
        print("[!] Could not locate Desktop folder. Target BAT is at:", target_bat)
        return
        
    for valid_desktop in set(valid_desktops):
        shortcut_path = os.path.join(valid_desktop, "ScamShield AI.lnk")
        ps_cmd = f'''
        $WshShell = New-Object -comObject WScript.Shell
        $Shortcut = $WshShell.CreateShortcut("{shortcut_path}")
        $Shortcut.TargetPath = "{target_bat}"
        $Shortcut.WorkingDirectory = "{project_root}"
        $Shortcut.Description = "Launch ScamShield AI Multi-Modal Scam Detection Dashboard"
        $Shortcut.IconLocation = "shell32.dll,23"
        $Shortcut.Save()
        '''
        import subprocess
        result = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True)
        if result.returncode == 0 and os.path.exists(shortcut_path):
            print(f"[SUCCESS] Desktop Shortcut created at: {shortcut_path}")
        else:
            print(f"[!] Warning for {shortcut_path}: {result.stderr or result.stdout}")

if __name__ == "__main__":
    create_shortcut()
