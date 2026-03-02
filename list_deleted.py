import os
import sys
import struct
import datetime

# Add the project root to sys.path so we can import modules
project_root = os.path.dirname(os.path.abspath(__file__))
sys.path.append(project_root)

from modules.data_recovery.scanner import _parse_recycle_bin

def format_size(size):
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} PB"

def main():
    print("="*60)
    print(" KLDF DELETED FILES LISTER ")
    print("="*60)
    
    # We'll scan C:\ as it's the most likely target
    target_drive = "C:\\"
    print(f"Scanning Recycle Bin on {target_drive}...")
    
    results = _parse_recycle_bin(target_drive, None, None, None)
    
    if not results:
        print("\nNo deleted files found or access denied.")
        print("Tip: Run this command as Administrator for full access.")
        return

    print(f"\nFound {len(results)} deleted files:")
    print("-" * 100)
    print(f"{'Name':<30} | {'Size':<10} | {'Deleted Date':<20} | {'Original Path'}")
    print("-" * 100)
    
    for r in results:
        name = r.get('name', 'Unknown')
        size = r.get('size', '0 B')
        deleted = r.get('modified', 'Unknown')
        orig_path = r.get('orig_path', 'Unknown')
        
        # Truncate name if too long
        display_name = (name[:27] + '...') if len(name) > 30 else name
        
        print(f"{display_name:<30} | {size:<10} | {deleted:<20} | {orig_path}")
    
    print("-" * 100)
    print(f"Total: {len(results)} files.")
    print("="*60)

if __name__ == "__main__":
    main()
