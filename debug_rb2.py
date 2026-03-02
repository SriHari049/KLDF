import os
import struct

def check():
    sid = r'C:\$Recycle.Bin\S-1-5-21-3244255266-834025628-3997253661-1000'
    found = 0
    for f in os.listdir(sid):
        if f.startswith('$I'):
            with open(os.path.join(sid, f), 'rb') as fp:
                h = fp.read()
                if len(h) >= 28:
                    ver = struct.unpack_from('<Q', h, 0)[0]
                    if ver == 2:
                        p_len = struct.unpack_from('<I', h, 24)[0]
                        p = h[28:28+p_len*2].decode('utf-16le', 'ignore').rstrip('\x00')
                        print(f'Match: {p}')
                        found += 1
    print('Total matches:', found)

if __name__ == '__main__':
    check()
