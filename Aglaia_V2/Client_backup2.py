#Project's client side lol
#Version: V2.4

import sqlite3
import time
import Aglaia_backup2 #Path to the server-side
import sys
import os
import platform

def c_cndb():
    try:
        conn = sqlite3.connect("client.db")
        return conn
    except sqlite3.Error:
        print("Client-side error occurred")
        time.sleep(10)
        sys.exit(0)
    
def Client_struct(conn):
    conn = c_cndb()
    cursor = conn.cursor()
    cursor.execute('''
                   CREATE TABLE IF NOT EXISTS C_Version (
                   Version TEXT
                   )
                   ''')
    
def Env():
    Env_Arr = [
    ("VS Code", ("VSCODE_PID", "VSCODE_INJECTION")),
    ("PyCharm", ("PYCHARM_HOSTED",)),
    ("Google Colab", ("COLAB_RELEASE_TAG", "COLAB_GPU")),
    ("Jupyter Notebook / Lab", ("JPY_PARENT_PID", "JUPYTER_SERVER_URL")),  
    ("Spyder", ("SPYDER_ARGS",)),
    ("Replit", ("REPL_ID", "REPLIT_USER")),
                ]
    Env_keys = set(os.environ.keys())
    for Environment, required_vars in Env_Arr:
        if Env_keys.intersection(required_vars):
            return Environment            
    return "Unknown / Standard Terminal"

def OSD(OPS,OPSV,Environment):
    print("Identifying the OS...")
    OPS = platform.system()
    time.sleep(1)
    if OPS == "Darwin":
        print("OS: MacOS")
    else:
        print(f"OS: {OPS}")
    print("Identifying OS version...")
    if OPS == "Darwin":
        OPSV, _, _ = platform.mac_ver()
        time.sleep(1)
        print(f"Version: MacOS {OPSV}")
    else:
        OPSV = platform.release()
        time.sleep(1)
        print(f"Version: {OPS} {OPSV}")
    print("Identifying the environment...")
    Environment = Env()
    time.sleep(1)
    print(f"Environment: {Environment}")
    return OPS,OPSV,Environment
    

    

def Ch_Version(C_Version):
    S_Version = Aglaia_backup2.S_Version()
    print("Checking current version...")
    time.sleep(1)
    if Aglaia_backup2.Version_compare(C_Version) == "Success":
        print("Version verification completed, no updates required")
        print(f"Version: {C_Version}")
        Aglaia_backup2.init()
    else:
        Confirm = input(f"Update to {S_Version} detected, confirm to execute the update? Type 'Yay' for confirm and 'Nay' for decline: ")
        if Confirm == "Nay" or Confirm != "Yay":
            print("Version verification failed, due to version mismatch, update declined, quitting the system...")
            time.sleep(3)
            sys.exit(0)
        else:
            conn = c_cndb()
            cursor = conn.cursor()
            print("Preparing for update...")
            time.sleep(5)
            cursor.execute("UPDATE C_Version SET Version = ?", (S_Version,))
            conn.commit()
            conn.close()
            print("Update completed")
            time.sleep(1)
            Aglaia_backup2.init()

def C_Init():
    conn = c_cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT Version FROM C_Version")
    C_Version = cursor.fetchone()[0]
    if C_Version:
        Ch_Version(C_Version)
    else:
        sys.exit("Client-side error occurred")



def C_Manual_V():
    conn = c_cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT EXISTS (SELECT 1 FROM C_Version)")
    Check = cursor.fetchone()[0]
    if not Check:
        cursor.execute("INSERT INTO C_Version (Version) VALUES (?)", ("V1.0",))
        conn.commit()
        conn.close()
    else:
        conn.close()

if __name__ == "__main__":
    conn = c_cndb()
    Client_struct(conn)
    C_Manual_V()
    OPS = None
    OPSV = None
    Environment = None
    OPS,OPSV, Environment = OSD(OPS,OPSV,Environment)
    C_Init()


