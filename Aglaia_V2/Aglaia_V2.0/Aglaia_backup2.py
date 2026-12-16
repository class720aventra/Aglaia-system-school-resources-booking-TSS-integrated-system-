#Server-side of the system

import matplotlib.pyplot as plt 
import sqlite3 #main backend (Will be replaced by Postgre soon)
import psycopg #PostgreSQL
import getpass #password
import datetime
import time
import hashlib #password SHA encrypt 
import random
import string
import PySimpleGUI as sg #GUI
import sys
import os
import shutil
import re
import Client_backup2 #Not really a module, but a client-side script to handle the client-side database and version checking



def cndb():
    try:
        conn=sqlite3.connect("main.db")
        return conn
    except sqlite3.Error:
        print("Error occurred")
        time.sleep(5)
        sys.exit(0)

def tab_struct(conn):
        #L0: regular user,
        #L1: technician (able to do approval in terms of item borrowing and handling etc),
        #Root: admin (able to take moderation actions on L0/L1 and access to backend of the system)
        #GM: seed account, no account should be about it (have access to database recovery)
        conn=cndb()
        cursor=conn.cursor()
        print("Initiallizing Server-side...")
        time.sleep(3)
        cursor.execute('''
                        CREATE TABLE IF NOT EXISTS Logins (
                        acc_name VARCHAR(50) PRIMARY KEY,
                        pwd CHAR(200) NOT NULL,
                        perm CHAR(10) NOT NULL
                        )
                        ''')

        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS Ban_log (
                       acc_name TEXT PRIMARY KEY,
                       reason TEXT,
                       duration TEXT
                       )
                       ''')

        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS Audit_log (
                       mod TEXT NOT NULL,
                       target TEXT,
                       action TEXT NOT NULL,
                       date DATETIME DEFAULT CURRENT_TIMESTAMP
                       )
                       ''')
        
        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS Venue (
                       Name TEXT NOT NULL,
                       RoomID VARCHAR(20) PRIMARY KEY
                       )
                       ''')
        
        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS Booking (
                       BorrowID CHAR(30) PRIMARY KEY,
                       acc_name TEXT NOT NULL,
                       RoomID VARCHAR(20),
                       Date TEXT NOT NULL,
                       Duration TEXT NOT NULL,
                       Reason TEXT NOT NULL,
                       Approval TEXT,
                       Notes TEXT                        
                       )
                       ''')

        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS Borrow (
                       BID CHAR(30) PRIMARY KEY,
                       acc_name TEXT NOT NULL,
                       items TEXT NOT NULL,
                       amount INTEGER NOT NULL,
                       reason TEXT NOT NULL,
                       borrow_date TEXT NOT NULL,
                       BDT CHAR(20),
                       return_date TEXT NOT NULL,
                       RDT CHAR(20),
                       period TEXT,
                       approval TEXT,
                       status TEXT
                       )
                       ''')

        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS available (
                       items TEXT NOT NULL,
                       IA INTEGER NOT NULL
                       )
                       ''')

        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS damage_rep (
                       RID CHAR(20) PRIMARY KEY,
                       date DATETIME DEFAULT CURRENT_TIMESTAMP,
                       acc_name TEXT,
                       items TEXT NOT NULL,
                       amount INTEGER,
                       reason TEXT NOT NULL,
                       resolved TEXT,
                       comment TEXT
                       )
                       ''')

        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS tickets (
                       acc_name TEXT NOT NULL,
                       TID TEXT NOT NULL,
                       type CHAR(1) NOT NULL,
                       date DATE DEFAULT CURRENT_TIMESTAMP,
                       location CHAR(20) NOT NULL,
                       issue TEXT NOT NULL,
                       resolved TEXT NOT NULL,
                       comment TEXT
                       )
                       ''')
        
        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS Error_log (
                       acc_name TEXT,
                       location TEXT,
                       Error TEXT NOT NULL,
                       Date DATETIME DEFAULT CURRENT_TIMESTAMP
                       )
                       ''')
        
        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS Update_log (
                       Version TEXT PRIMARY KEY,
                       Date TEXT DEFAULT CURRENT_TIMESTAMP
                       )
                       ''')
        
        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS Update_content (
                       Version TEXT NOT NULL,
                       Type TEXT NOT NULL,
                       Content TEXT NOT NULL
                       )
                       ''')

        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS SQL_Injection_log (
                       acc_name TEXT NOT NULL,
                       location TEXT NOT NULL,
                       Flagged_input TEXT NOT NULL
                       )
                       ''') #Hall of Shame

        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS Ban_appeal (
                       AID TEXT NOT NULL,
                       acc_name TEXT NOT NULL,
                       Appeal_message TEXT NOT NULL,
                       Date DATETIME DEFAULT CURRENT_TIMESTAMP,
                       Status TEXT NOT NULL
                       )
                       ''')
        
        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS Library_bk (
                       BooksID CHAR(40) NOT NULL PRIMARY KEY,
                       Books_name TEXT NOT NULL,
                       DDC CHAR(3),  
                       Published_date TEXT NOT NULL,
                       Stock INTEGER NOT NULL
                       )
                       ''')
        
        cursor.execute('''
                       CREATE TABLE IF NOT EXISTS Library_bk_bor (
                       acc_name VARCHAR(50) NOT NULL,
                       BooksID CHAR(40) NOT NULL,
                       Books_name TEXT NOT NULL,
                       Borrow_date TEXT NOT NULL,
                       Return_date TEXT NOT NULL,
                       Dued INTETER NOT NULL
                       )
                       ''')
        
        conn.commit()
        conn.close()
        print("Server-side initiallized")
        print()

def SQL_Injection_Ch(String,account):  #Flag SQL injection attempts in the input string and instant terminate any accounts who is trying to SQL injection even the entire server-side SQL query is parameterized query, so it acts as a double check lol
        if account == "B_Account":
            return None
        SQLI_Arr = []
        Flagged_words_Arr = [
        ("Boolean-based", r"(\bOR\b|\bAND\b)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+"),
        ("Inline statement", r";\s*(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE)\b"),
        ("UNION SELECT", r"\bUNION\b\s+(\bALL\b\s+)?\bSELECT\b"),
        ("Comment", r"--"),
        ("Block comment", r"/\*.*?\*/"),
        ("EXEC", r"\bEXEC(\s|\()+"),
        ("SLEEP", r"\bSLEEP\s*\("),
        ("WAITFOR DELAY", r"\bWAITFOR\s+DELAY\b"),
        ("INFORMATION_SCHEMA", r"\bINFORMATION_SCHEMA\b"),
        ("CHAR comparison", r"\bCHAR\(\d+\)\s*=\s*CHAR\(\d+\)"),
        ]
        SU = String.count("'") -  String.count(r"\'") #Single quote
        DU = String.count('"') -  String.count(r'\"') #Double quote
        QBD = (SU % 2 != 0) or (DU % 2 != 0)
        if QBD:
            SQLI_Arr += ["Unbalanced quotes/String breaks"]
        for A,B in Flagged_words_Arr:
            matches = re.findall(B, String, re.IGNORECASE)
            if matches:
                SQLI_Arr += [A]
        if len(SQLI_Arr) != 0:
            conn=cndb()
            cursor=conn.cursor()
            for i in SQLI_Arr:
                cursor.execute("INSERT INTO SQL_Injection_log (acc_name, location, Flagged_input) VALUES (?, ?, ?)", (account, "SQL Injection check", i,))
            cursor.execute("UPDATE Logins SET perm = ? WHERE acc_name = ?", ("Banned", account,))
            cursor.execute("INSERT INTO Ban_log (acc_name, reason, duration) VALUES (?, ?, ?)", (account, "SQL Injection attempt", "N/A",))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", ("N/A", account, "Ban",))
            conn.commit()
            conn.close()
            print("*****************************************************")
            print("WARNING! SQL injection is detected/suspected in the login session, to keep the system safe, your account has been automatically terminated and it's a permanent action. Please file an appeal if you think this is a false positive")
            print("*****************************************************")
            time.sleep(5)
            sys.exit(0)
        else:
            return None


def SQL_Injection_Login(String):  #Flag SQL injection attempts in the login session input and terminate the session. Unlike SQL_Injection_Ch, it does NOT ban the account since it may not exist or may not be authenticated yet
    SQLI_Arr = []
    Flagged_words_Arr = [
    ("Boolean-based", r"(\bOR\b|\bAND\b)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+"),
    ("Inline statement", r";\s*(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE)\b"),
    ("UNION SELECT", r"\bUNION\b\s+(\bALL\b\s+)?\bSELECT\b"),
    ("Comment", r"--"),
    ("Block comment", r"/\*.*?\*/"),
    ("EXEC", r"\bEXEC(\s|\()+"),
    ("SLEEP", r"\bSLEEP\s*\("),
    ("WAITFOR DELAY", r"\bWAITFOR\s+DELAY\b"),
    ("INFORMATION_SCHEMA", r"\bINFORMATION_SCHEMA\b"),
    ("CHAR comparison", r"\bCHAR\(\d+\)\s*=\s*CHAR\(\d+\)"),
    ]
    SU = String.count("'") -  String.count(r"\'")
    DU = String.count('"') -  String.count(r'\"')
    QBD = (SU % 2 != 0) or (DU % 2 != 0)
    if QBD:
        SQLI_Arr += ["Unbalanced quotes/String breaks"]
    for A,B in Flagged_words_Arr:
        matches = re.findall(B, String, re.IGNORECASE)
        if matches:
            SQLI_Arr += [A]
    if len(SQLI_Arr) != 0:
        conn=cndb()
        cursor=conn.cursor()
        for i in SQLI_Arr:
            cursor.execute("INSERT INTO SQL_Injection_log (acc_name, location, Flagged_input) VALUES (?, ?, ?)", ("N/A", "Login session", i))
        conn.commit()
        conn.close()
        print("*****************************************************")
        print("WARNING! SQL injection is detected/suspected in the login session, terminating the session for safety")
        print("*****************************************************")
        time.sleep(3)
        sys.exit(0)
    else:
        return None


def C_Login(conn):  #Create an account, usually default to be regular user
        conn=cndb()
        cursor=conn.cursor()
        print("*****************************************************")
        print()
        account = input("Enter your username for creating account. Type 'quit' to cancel: ")
        print()
        if account == "quit":
            sys.exit(0)
        SQL_Injection_Login(account)
        while True:
            password = getpass.getpass("Please create a password for creating account: ")
            SQL_Injection_Login(password)
            if len(password) <= 8:
                print("Password length doesn't meet the requirement of minimal of 8 letters")
            else:
                print("*****************************************************")
                break
        while True:
            check_pwd = getpass.getpass("Please enter your password once again: ")
            SQL_Injection_Login(check_pwd)
            if check_pwd == password:
                password=hashlib.sha3_512(password.encode('utf-8')).hexdigest()
                Perm = 'L0'
                try:
                    cursor.execute("INSERT INTO Logins (acc_name, pwd, perm) VALUES (?, ?, ?)", (account, password, Perm,))
                    cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", ("N/A", account, f"Account {account} has been created"))
                except sqlite3.Error as e:
                    cursor.execute("INSERT INTO Error_log (acc_name, Error) VALUES (?, ?)", ("N/A", f"Failed to create account {account}, reason: {e}"))
                    conn.commit()
                    conn.close()
                    print(f"Error occuared. Reason: {e}")
                conn.commit()
                conn.close()
                break
            else:
                print("Password doesn't match, try again")
        print("account created, happy using")

def Login(conn):  #Login session
    conn=cndb()
    cursor = conn.cursor()
    attempts = 5
    while True:
        print()
        print("*****************************************************")
        print()
        account = input("Login account: ")
        print()
        SQL_Injection_Login(account)
        if account == "B_Account":
                print("Warning! You are logging in by using godmode account")
                print("this action will be logged to the audit log")
                print("Your account will get terminated if we figured out unauthorised user is trying to login into this account")
        print()
        E_password = getpass.getpass("Enter the password: ")
        print()
        SQL_Injection_Login(E_password)
        password = E_password.encode('utf-8')
        password = hashlib.sha3_512(password).hexdigest() #Who can refuse password hashing?
        try:
            cursor.execute("SELECT * FROM Logins WHERE acc_name = ?",(account,))
            Compare = cursor.fetchall()
            if Compare:
                Perm = Compare[0][2]
                if Compare[0][1] == password:
                    break
                else:
                    attempts -= 1
                    print("*****************************************************")
                    print(f"Incorrect password, {attempts} attempts left") #Prevent brute force
                    print("*****************************************************")
                    if attempts <= 0:
                        Reset(account)
            else:
                attempts -= 1
                print("*****************************************************")
                print(f"Incorrect password, {attempts} attempts left") #Prevent brute force
                print("*****************************************************")
                if attempts <= 0:
                    Reset(account)
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Login", f"Login error, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"Error occuared. Reason: {e}")
    if Perm == 'Banned':  #Check rather the account is terminated 
        cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Login", f"Trying to login with a terminated account {account} but access denied"))
        cursor.execute("SELECT * FROM Ban_log where acc_name = ?", (account,))
        Result = cursor.fetchall()
        Duration = Result[0][2]
        Reason = Result[0][1]
        cursor.execute("SELECT date FROM Audit_log WHERE target = ? AND action = ?", (account, "Ban",))
        Date = cursor.fetchone()[0]
        #cursor.execute("SELECT Bl.acc_name, Bl.reason, Bl.duration, Al.date FROM Ban_log AS Bl, Audit_log AS Al WHERE Bl.acc_name = Al.target AND Al.target = ? AND action = 'Ban'", (account,))
        #Result = cursor.fetchall()
        #print(f"Test: {Result}")
        #Reason = Result[0][1]
        #Duration = Result[0][2]
        #Date = Result[0][3]
        if Reason and Duration:
            print("*****************************************************")
            print(f"Account has been terminated by admin on {Date}")
            print(f"Reason: {Reason}")
            print(f"Duration: {Duration}")
            print("*****************************************************")
        conn.commit()
        conn.close()
        return None,Perm
    else:
        if account == "B_Account":  #Permission of base account is way too OP so it must get logged to audit log
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", ("N/A", "B_Account", "Successful login attempt of Godmode account is detected"))
            conn.commit()
            conn.close()
        return account,Perm

def P_Reset(account):  #Password reset
    conn=cndb()
    cursor=conn.cursor()
    if account == "B_Account":
        cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", ("N/A", "B_Account", "Someone was attempting to gain access to the backend's godmode account"))
        conn.commit()
        conn.close()
        print("You don't have permission to reset this account's password for sake of safety")
        time.sleep(10)
        sys.exit(0)
    print("*****************************************************")
    print("This feature is for you to reset your account's password, make sure that you type in your new password which is completely different to your former password")
    print("*****************************************************")
    while True:
        Password = getpass.getpass("Enter the new password: ")
        SQL_Injection_Ch(Password, account)
        if len(Password) <= 8:
            print("Password length does't meet the requirement of minimal 8 letters")
        else:
            N_Password = Password.encode('utf-8')
            N_Password = hashlib.sha3_512(N_Password).hexdigest()
            cursor.execute("SELECT pwd FROM Logins WHERE acc_name = ?", (account,))
            Check = cursor.fetchone()[0]
            if Check:
                if Check == N_Password:
                    print("Please enter a new password which is different from your old password: ")
                else:
                    break
            else:
                print("Error occurred: Account not found")
    print("*****************************************************")
    Confirm = input("Are you sure you are going to overwrite the old password with a new password? Type 'Yay' for confirm and 'Nay' for decline: ")
    print("*****************************************************")
    if Confirm == "Nay" or Confirm != "Yay":
        conn.close()
        print("Exiting the system")
        time.sleep(10)
        sys.exit(0)
    cursor.execute("UPDATE Logins SET pwd = ? WHERE acc_name = ?", (N_Password, account,))
    conn.commit()
    conn.close()
    print("Password reset successfully")
    time.sleep(5)
    sys.exit(0)

def L_Appeal(): #Account recovery service however we are not Steam, it is not guaranteed to have lost account recovered
    conn=cndb()
    cursor=conn.cursor()
    print("*****************************************************")
    print("This feature is for you to appeal for an account lost")
    print("However our technicans or admins are NOT guaranteed to help you recover the account")
    print("So in worst case scenario, you need to create a new account")
    print("*****************************************************")
    ID = string.ascii_letters + string.digits
    ID = ' '.join(random.choices(ID, k = 30))
    Issue = input("Please type in the issue regarding to the account lost, describe as much as you can so that we can assist as much as we can: ")
    print("*****************************************************")
    Confirm = input("Are you sure you are going to appeal this account lost? Type 'Yay' for confirm and 'Nay' for decline: ")
    print("*****************************************************")
    if Confirm == "Nay" or Confirm != "Yay":
        conn.close()
        print("Exiting the system")
        time.sleep(10)
        sys.exit(0)
    cursor.execute("INSERT INTO tickets (acc_name, TID, type, location, resolved, comments) VALUES (?, ?, ?, ?, ?, ?)", ("N/A", ID, "Urgent (account lost)", "N/A", "Not resolved", Issue,))
    conn.commit()
    conn.close()
    print("Ticket raised, our staff will inform you if they have recovered your account")
    time.sleep(10)
    sys.exit(0)


def Reset(account):
    print("*****************************************************")
    print()
    print("If you see this message, you have failed to login to an account due to either no longer able to remember the password nor the account name itself")
    print("Choose the following options")
    print("1: Reset password")
    print("2: Appeal for the account lost (Takes time to respond)")
    print("E: Quit the system")
    print()
    print("*****************************************************")
    Options = input("Enter the option: ")
    if Options == "1":
        P_Reset(account)
    elif Options == "2":
        L_Appeal()
    else:
        print("Quitting the system...")
        time.sleep(10)
        sys.exit(0)

def Ban_appeal(conn):
    conn = cndb()
    cursor = conn.cursor()
    print("*****************************************************")
    print()
    print("This feature is for you to appeal for an account termination")
    print("However it is NOT guaranteed that our admins will approve your appeal")
    print("Please read the following instructions carefully before you appeal: ")
    print()
    print("1: You can ONLY appeal for your own account, you are NOT allowed to appeal for other accounts")
    print("2: You can ONLY appeal the termination 30 days after the termination, if you appeal before 30 days, your appeal will be automatically voided")
    print("3: Either temporary or permanent termination, you can appeal for it")
    print("4: You must provide a valid reason for your appeal")
    print("5: Even if we have evidence to terminate your account, if you want your account to be unbanned, make sure you show your sincerity")
    print("6: Dishonest/AI slop (written by AI) appeal will be automatically voided and your account will likely to be permanently terminated")
    print("7: DO NOT beg admins to review your appeal, this would not help the progress in any meaningful way")
    print("8: Termination appeal for unappealable account terminations will be automatically voided as well")
    print()
    print("*****************************************************")
    Confirm1 = input("Are you all clear with the instructions above? Type 'Yay' for confirm and 'Nay' for decline: ")
    if Confirm1 == "Nay" or Confirm1 != "Yay":
        conn.close()
        print("Task cancelled, quitting the system...")
        time.sleep(3)
        sys.exit(0)
    ID = string.ascii_letters + string.digits
    ID = ' '.join(random.choices(ID, k = 30))
    Tar_Acc = input("Enter the account you want to appeal for (No input check in this column so make sure you enter a valid account or the appeal will get voided too): ")
    Tar_Appeal = input("Enter the reason for your appeal: ")
    Confirm2 = input("Are you sure you are going to appeal for the account termination? Type 'Yay' for confirm and 'Nay' for decline: ")
    if Confirm2 == "Nay" or Confirm2 != "Yay":
        conn.close()
        print("Task cancelled")
        return None
    try:
        cursor.execute("INSERT INTO Ban_appeal (AID, acc_name, Appeal_message, Status) VALUES (?, ?, ?)", (ID, Tar_Acc, Tar_Appeal, "Pending",))
    except sqlite3.Error as e:
        cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", ("N/A", "Account Termination Appeal", f"Failed to file an appeal: {e}",))
        conn.commit()
        conn.close()
        print(f"Error occuared. Reason: {e}")
        return conn
    conn.commit()
    conn.close()
    print("Appeal submitted, our admins will review your appeal and inform you of the result")
    return conn

def Check_BanAppeal(conn):
    conn = cndb()
    cursor = conn.cursor()
    print("*****************************************************")
    print()
    Tar = input("Enter the terminated user account to review the appeal, make sure that you have typed the username correctly: ")
    cursor.execute("SELECT * FROM Ban_appeal WHERE acc_name = ?", (Tar,))
    List = cursor.fetchall()
    if List:
        for row in List:
            print(f"Appeal ID: {row[0]}, Account: {row[1]}, Appeal message: {row[2]}, Date: {row[3]}, Status: {row[4]}")
    else:
        print(f"No appeal has been filed by {Tar}, make sure that the name of the username is correct")
    print()
    print("*****************************************************")
    conn.close()
    return conn

def Ban_Appeal_Sys(conn):
    print("*****************************************************")
    print()
    print("1: File an appeal for a terminated account")
    print("2: Check the status of the filed appeal for the terminated account")
    print("E: Quit")
    print()
    print("*****************************************************")
    Options = input("Enter the options: ")
    if Options == "1":
        Ban_appeal(conn)
    elif Options == "2":
        Check_BanAppeal(conn)
    else:
        return conn


def M_Borrow(conn,account,Perm): 
    print("----------------------------------------") 
    print()
    print("Choose the options: ")
    print("1: Borrow items")
    print("2: check for available items (currently)")
    print("3: Check for items borrowing request")
    if Perm != "L0":
        print("4: items borrowing approval")
    print("E: return to menu")
    print()
    print("----------------------------------------") 
    Options = input("Enter the options: ")
    if Options == "1":
        Borrow(conn,account)
    elif Options == "2":
        L_Borrow(conn)
    elif Options == "3":
        C_Borrow(conn,account)
    elif Options == "4":
        Approval(conn,account,Perm)
    else:
        return conn,account,Perm


def Borrow(conn, account):  #Items borrowing feature however kinda bothered to do a detailed periodatic borrowing
    conn=cndb()
    Items = input("Please enter what to borrow: ")
    SQL_Injection_Ch(Items, account)
    while True:
        try:
            Amount = int(input("Enter the amount of items to borrow: "))
        except ValueError:
            print("Please enter a valid number")
            continue
        if Amount > 0:
            break
        else:
            print("Please enter a valid number")
    cursor = conn.cursor()
    Reason = input("Enter the reason to borrow the items: ")
    SQL_Injection_Ch(Reason, account)
    cursor.execute("SELECT amount,borrow_date,BDT,return_date,RDT,period FROM BORROW WHERE items = ?",(Items,))
    List = cursor.fetchall()
    if List:
        print("Appearently for the items you want to borrow, the following date and time slot is unavailable")
        for VRow in List:
            print(VRow)
    BDate = input("Enter the borrow date, enter it in DD-MM-YYYY format: ")
    SQL_Injection_Ch(BDate, account)
    BDateTime = input("Enter the time where you need to borrow it, either enter the exact time to the class period: ")
    SQL_Injection_Ch(BDateTime, account)
    Periodic = input("Are you going to periodically borrow the items you request? enter the day of week or 'N' for no: ")
    SQL_Injection_Ch(Periodic, account)
    if Periodic != "N" and Periodic != " ":
        C1=input("Warning! if you choose periodically borrowing, the day of the week you typed in would be the day you need to borrow it periodically, confirm? Type 'Y' for confirm, type 'N' or leave blank for no: ")
        SQL_Injection_Ch(C1, account)
        if C1=='Y':
            print("Periodic borrowing confirmed")
        else:
            Periodic = 'N'
    else:
        print("Ad hoc borrowing confirmed")
    RDate = input("Enter the day where you will return the items: ")
    SQL_Injection_Ch(RDate, account)
    RDateTime = input("Enter the time of the day where you will return the items: ")
    SQL_Injection_Ch(RDateTime, account)
    Approve = "Pending"
    ID = string.ascii_letters + string.digits
    ID = ' '.join(random.choices(ID, k = 30))
    try:
        cursor.execute("INSERT INTO Borrow (BID, acc_name, items, amount, reason, borrow_date, BDT, return_date, RDT, period, approval, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (ID, account, Items, Amount, Reason, BDate, BDateTime, RDate, RDateTime, Periodic, Approve, "Pending",))
        print("You have made a borrow list, now wait for approval")
    except sqlite3.Error as e:
        cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Making a borrow request"), f"Request error, reason: {e}")
        conn.commit()
        conn.close()
        print(f"Error occurred. Reason: {e}")
        return conn,account
    conn.commit()
    conn.close()
    return conn,account

def L_Borrow(conn):  #Check the remaining available items can be borrowed
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM available")
    List=cursor.fetchall()
    print("----------------------------------------") 
    print("List of available items (real time):")
    print()
    if List:
        for row in List:
            print(f"Items: {row[0]}, Stock available: {row[1]}")
    print()
    print("----------------------------------------") 
    conn.close()
    return conn

def Return(conn,account): #apparently it is only able to handle the return of one kind of item
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT BID, items, amount, borrow_date, return_date FROM Borrow WHERE acc_name = ? and approval = ?",(account, "Approved"))
    List=cursor.fetchall()
    for row in List:
        print(f"Borrowing ID: {row[0]}, Items: {row[1]}, Quantity: {row[2]}, Borrow date: {row[3]}, Return date: {row[4]}")
    while True:
        IReturn = input("Type in the borrow request ID you would like to return items: ")
        SQL_Injection_Ch(IReturn, account)
        cursor.execute("SELECT EXISTS(SELECT 1 FROM Borrow WHERE BID = ?)", (IReturn,))
        Check = cursor.fetchone()[0]
        if Check:
            break
        else:
            print("Request ID not found")
    Confirm = input(f"Are you sure you are going to return the items you borrowed in {IReturn}? Type 'Yay' for confirm and 'Nay' for deny: ")
    SQL_Injection_Ch(Confirm, account)
    if Confirm != "Yay" or Confirm == "Nay":
        conn.close()
        print("Return cancelled")
        return conn,account
    try:
        cursor.execute("UPDATE Borrow SET status = ? WHERE BID = ?", ("Returned", IReturn,))
        cursor.execute("SELECT amount FROM Borrow WHERE BID = ?", (IReturn,))
        NumFetch = int(cursor.fetchone()[0])
        cursor.execute("SELECT items FROM Borrow WHERE BID = ?", (IReturn,))
        IFetch = cursor.fetchone()[0]
        cursor.execute("UPDATE available SET IA = (IA + ?) WHERE items = ?", (NumFetch, IFetch,))
    except sqlite3.Error as e:
        cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Items return", f"Reason: {e}"))
        print(f"Error occurred. Reason: {e}")
    conn.commit()
    conn.close()
    return conn,account

def C_Borrow(conn,account):  #Check account's every borrowing request
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM Borrow WHERE acc_name = ?", (account,))
    List = cursor.fetchall()
    print("----------List of items you have borrowed----------")
    print()
    if List:
        for row in List:
            print(f"Borrow ID: {row[0]}, Account: {row[1]}, Items: {row[2]}, Amount: {row[3]}, Reason: {row[4]}, Borrow date: {row[5]}, Borrow time: {row[6]}, Return date: {row[7]}, Return time: {row[8]}, Periodic borrowing: {row[9]}, Approval: {row[10]}, Status: {row[11]}")
    conn.close()
    print()
    print("---------------------------------------------------")
    return conn,account

def Approval(conn,account,Perm):  #Approve the borrowing
    conn=cndb()
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM Borrow")
    List = cursor.fetchall()
    for row in List:
        print(row)
    SA = input("Please enter the borrow ID to be approved: ")
    SQL_Injection_Ch(SA, account)
    Approve = ""
    while True:
        cursor.execute("SELECT EXISTS(SELECT 1 FROM Borrow WHERE BID = ?)", (SA,))
        Check = cursor.fetchone()[0]
        if Check:
            while Approve != "Approved" and Approve != "Denied":
                Approve = input("Enter the result of approval. Can only either be 'Approved' or 'Denied: ")
                SQL_Injection_Ch(Approve, account)
            break
        else:
            print("Invalid Borrow request ID")
    if Approve == "Approved":
        try:
            cursor.execute("UPDATE Borrow SET approval = ? WHERE BID = ?", (Approve, SA,))
            cursor.execute("SELECT amount FROM Borrow WHERE BID = ?", (SA,))
            Check3 = int(cursor.fetchone()[0])
            cursor.execute("SELECT items FROM Borrow WHERE BID = ?", (SA,))
            Check4 = cursor.fetchone()[0]
            cursor.execute("SELECT IA FROM available WHERE items = ?", (Check4,))
            Check5 = int(cursor.fetchone()[0])
            Sum = Check5 - Check3
            if Sum <= 0:
                Sum = 0
            cursor.execute("UPDATE available SET IA = ? WHERE items = ?", (Sum, Check4,))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Approved borrow request, ID: {SA}"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Borrow approval", f"Failed to approve borrow request {SA}, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"error occurred. Reason: {e}")
            return conn,account,Perm
    else:
        try:
            cursor.execute("UPDATE Borrow SET approval = ? WHERE BID = ?", ("Denied", SA,))
        except sqlite3.Error as G:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Borrow approval", f"Failed to decline borrow request {SA}, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"Error occurred. Reason: {G}")
            return conn,account,Perm
    conn.commit()
    conn.close()
    return conn,account,Perm

#---------------------------------------------------------------------
#Library, checking and searching the books held in Library_bk
#---------------------------------------------------------------------
def L_Check_Books(conn):  #Check the available books in the library
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT BooksID, Books_name, DDC, Published_date, Stock FROM Library_bk ORDER BY Books_name")
    List=cursor.fetchall()
    print("----------List of available books in the library----------")
    print()
    if List:
        for row in List:
            print(f"Books ID: {row[0]}, Books name: {row[1]}, DDC: {row[2]}, Published date: {row[3]}, Stock available: {row[4]}")
    else:
        print("There is no book recorded in the library yet")
    print()
    print("-----------------------------------------------------------")
    conn.close()
    return conn

def L_Find_Books(conn,account):  #Find the specific books by their name, part of the name is also accepted
    conn=cndb()
    cursor=conn.cursor()
    Keyword = input("Enter the name of the book you want to find, part of the name is also accepted: ")
    SQL_Injection_Ch(Keyword, account)
    Keyword = Keyword.strip()
    if not Keyword:
        print("No book name is entered, returning to menu")
        conn.close()
        return conn,account
    #LIKE reads % and _ as wildcards, escape them so the book name is searched literally
    Search = Keyword.replace("!", "!!").replace("%", "!%").replace("_", "!_")
    cursor.execute("SELECT BooksID, Books_name, DDC, Published_date, Stock FROM Library_bk WHERE Books_name LIKE ? ESCAPE '!' ORDER BY Books_name", ("%"+Search+"%",))
    List = cursor.fetchall()
    print(f"----------Books matching {Keyword}----------")
    print()
    if List:
        for row in List:
            print(f"Books ID: {row[0]}, Books name: {row[1]}, DDC: {row[2]}, Published date: {row[3]}, Stock available: {row[4]}")
    else:
        print("No book in the library matches the name you entered")
    print()
    print("-----------------------------------------------------------")
    conn.close()
    return conn,account

def L_Find_Book_Class(conn,account):  #Find the books under the specific DDC class or with the specific Books ID
    conn=cndb()
    cursor=conn.cursor()
    print("----------Find books by DDC/Books ID----------")
    print()
    print("1: Find by DDC (Dewey Decimal Classification)")
    print("2: Find by Books ID")
    print("E: Return to menu")
    print()
    print("----------------------------------------------")
    Options = input("Enter the option: ")
    if Options == "1":
        while True:
            DDC = input("Enter the DDC class to find the books under it, e.g. 005 for the 005 class or 5 for the whole 500-599 class: ")
            SQL_Injection_Ch(DDC, account)
            DDC = DDC.strip()
            if DDC.isdigit():
                break
            else:
                print("Please enter a valid DDC class, digits only")
        cursor.execute("SELECT BooksID, Books_name, DDC, Published_date, Stock FROM Library_bk WHERE DDC LIKE ? ORDER BY Books_name", (DDC+"%",))
        List = cursor.fetchall()
        print(f"----------Books under DDC {DDC}----------")
    elif Options == "2":
        while True:
            BooksID = input("Enter the Books ID (40 characters, letters and numbers) to find the book: ")
            SQL_Injection_Ch(BooksID, account)
            BooksID = BooksID.strip()
            if len(BooksID) == 40:
                break
            else:
                print("Please enter a valid Books ID, it should be exactly 40 characters")
        cursor.execute("SELECT * FROM Library_bk WHERE BooksID = ? COLLATE NOCASE", (BooksID,))
        List = cursor.fetchall()
        print(f"----------Book with Books ID {BooksID}----------")
    else:
        print("Returning to menu")
        conn.close()
        return conn,account
    print()
    if List:
        for row in List:
            print(f"Books ID: {row[0]}, Books name: {row[1]}, DDC: {row[2]}, Published date: {row[3]}, Stock available: {row[4]}")
    else:
        print("No book is found")
    print()
    print("-----------------------------------------------------------")
    conn.close()
    return conn,account

#---------------------------------------------------------------------
def Venue_booking(conn,account):
    conn=cndb()
    cursor = conn.cursor()
    while True:
        VBooking = input("Enter the room number/location to borrow the venue. If it doesn't have a room number, just enter the name of the venue: ")
        SQL_Injection_Ch(VBooking, account)
        cursor.execute("SELECT EXISTS(SELECT 1 FROM Venue WHERE RoomID = ?)", (VBooking,))
        Check = cursor.fetchone()[0]
        if Check:
            break
        else:
            print("Invalid room number/location")
    Reason = input("Enter the reason of why youn want to borrow this venue: ")
    SQL_Injection_Ch(Reason, account)
    Date = input("Enter the date where you need to book the venue. Input it in DD-MM-YYYY format: ")
    Time = input(f"Enter the time where you want to book {VBooking} at {Date}. Format should be HH:MM (start time) - HH:MM (finish time) or enter the lesson session: ")
    SQL_Injection_Ch(Time, account)
    Confirm = input(f"Are you sure you are going to book {VBooking} at {Date} from {Time} to ? Type 'Yay' for confirm and 'Nay' for cancel: ")
    SQL_Injection_Ch(Confirm, account)
    if Confirm != "Yay" or Confirm == "Nay":
        conn.close()
        print("Booking cancelled")
        return conn,account
    ID = string.ascii_letters + string.digits
    ID = ' '.join(random.choices(ID, k = 30))
    try:
        cursor.execute("INSERT INTO Booking (BorrowID, acc_name, RoomID, Date, Duration, Reason, Approval, Notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",(ID, account, VBooking, Date, Time, Reason, "Pending", "N/A",))
    except sqlite3.Error as e:
        cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Venue booking", f"Failed to make a book request, reason: {e}"))
        conn.commit()
        conn.close()
        print(f"Error occurred. Reason: {e}")
        return conn,account
    conn.commit()
    conn.close()
    print("Booking has been successfully made")
    return conn,account

def VBCheck(conn,account):  
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM Booking WHERE acc_name = ?", (account,))
    List = cursor.fetchall()
    print(f"Venue Booking history made by {account}")
    if List:
        for row in List:
            print(f"Booking ID: {row[0]}, Account: {row[1]}, Room ID: {row[2]}, Date: {row[3]}, Duration: {row[4]}, Reason: {row[5]}, Approval: {row[6]}, Notes: {row[7]}")
    conn.close()
    return conn,account

def VAdj(conn,account):
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT BorrowID, acc_name, RoomID, Date FROM Booking WHERE acc_name = ?", (account,))
    List = cursor.fetchall()
    if List:
        for row in List:
            print(f"Borrow ID: {row[0]}, Account: {row[1]}, Room ID: {row[2]}, Date: {row[3]}")
    while True:
        Adjust = input("Enter the venue booking ID to change target room to be booked, type 'End' or 'end' to finish: ")
        cursor.execute("SELECT EXISTS (SELECT 1 FROM Booking WHERE BorrowID = ?)", (Adjust,))
        Check = cursor.fetchone()[0]
        if Check:
            break
        else:
            print("Booking ID not found")
    while True:
        Target = input("Enter the new room ID number in order to change room to be booked: ") 
        cursor.execute("SELECT EXISTS (SELECT 1 FROM Venue WHERE RoomID = ?)", (Target,))
        TCheck = cursor.fetchone()[0]
        if TCheck:
            break
        else:
            print("Invalid roomID")
    Confirm = input(f"Confirm to make change of the venue booking ticket ID {Adjust}? Type 'Yay' for confirm and 'Nay' for decline: ")
    if Confirm == "Nay" or Confirm != "Yay":
        conn.close()
        print("Process cancelled")
        return conn,account
    try:
        cursor.execute("UPDATE Booking SET RoomID = ? WHERE BorrowID = ?", (Target, Adjust,))
    except sqlite3.Error as e:
        cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Venue booking amendment", f"Failed to make amendment of booking ID {Target}, reason: {e}"))
        conn.commit()
        conn.close()
        print(f"Error occurred. Reason: {e}")
        return conn,account
    conn.commit()
    conn.close()
    print("Venue booking amendment has been commited")
    return conn,account

def VDTAdj(conn,account):
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT BorrowID, acc_name, RoomID, Date, Duration FROM Booking WHERE acc_name = ?", (account,))
    List = cursor.fetchall()
    print(f"Venuw booking made by {account}:")
    if List:
        for row in List:
            print(f"Booking ID: {row[0]}, Account: {row[1]}, Room ID: {row[2]}, Date: {row[3]}, Duration: {row[4]}")
    Type = 0
    while Type != 1 and Type != 2:
        print("1: Amend the booking date")
        print("2: Amend the booking period")
        try:
            Type = int(input("Enter the corresponding number of amendment to amend the booking details: "))
        except ValueError:
            print("Invalid input")
    if Type == 1:
        while True:
            Target = input("Enter the booking ID to amend the booking date: ")
            cursor.execute("SELECT EXISTS (SELECT 1 FROM Booking WHERE BorrowID = ?)", (Target,))
            Check = cursor.fetchone()[0]
            if Check:
                break
            else:
                print("ID not found")
        TDate = input("Enter the new date to amend the booking date: ")
        Confirm = input("Confirm? Type 'Yay' for confirm and 'Nay' for decline: ")
        if Confirm == 'Nay' or Confirm != 'Yay':
            conn.close()
            print("Process cancelled")
            return conn,account
        try:
            cursor.execute("UPDATE Booking SET Date = ? WHERE BorrowID = ?", (TDate, Target,))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Venue booking amendment", f"Failed to make amendment of booking ID {Target}, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"Error occurred. Reason: {e}")
            return conn,account
        conn.commit()
        conn.close()
        print(f"Booking date of {Target} has been committed")
    elif Type == 2:
        while True:
            Target = input("Enter the booking ID to amend the booking period: ")
            cursor.execute("SELECT EXISTS (SELECT 1 FROM Booking WHERE BorrowID = ?)", (Target,))
            Check = cursor.fetchone()[0]
            if Check:
                break
            else:
                print("ID not found")
        TPeriod = input("Enter the new date to amend the booking period: ")
        Confirm = input("Confirm? Type 'Yay' for confirm and 'Nay' for decline: ")
        if Confirm == 'Nay' or Confirm != 'Yay':
            conn.close()
            print("Process cancelled")
            return conn,account
        try:
            cursor.execute("UPDATE Booking SET Duration = ? WHERE BorrowID = ?", (TPeriod, Target,))
        except sqlite3.Error as G:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Venue booking amendment", f"Failed to make amendment of booking ID {Target}, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"Error occurred. Reason: {G}")
            return conn,account
        conn.commit()
        conn.close()
        print(f"Booking period of {Target} has been committed")

def VB_Del(conn,account):
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM Booking WHERE acc_name = ?", (account,))
    List = cursor.fetchall()
    print("--------------------")
    print()
    if List:
        for row in List:
            print(f"Borrow ID: {row[0]}, Account: {row[1]}, Room ID: {row[2]}, Date: {row[3]}, Duration: {row[4]}, Reason: {row[5]}, Approval: {row[6]}, Notes: {row[7]}")
    print()
    print("--------------------")
    Del_Arr = []
    while True:
        Target = input("Enter the venue booking request ID to have them removed, type 'End' or 'end' to finish: ")
        if Target == "End" or Target == "end":
            break
        cursor.execute("SELECT EXISTS (SELECT 1 FROM Booking WHERE BorrowID = ?)", (Target,))
        Check = cursor.fetchone()[0]
        if Check:
            Del_Arr += [Target]
        else:
            print("Invalid booking ID")
    if len(Del_Arr) == 0:
        conn.close()
        print("No booking tickets are being removed")
        return conn,account
    Confirm = input("Confirm to delete those tickets? Type 'Yay' for confirm and 'Nay' for decline: ")
    if Confirm == "Nay" or Confirm != "Yay":
        conn.close()
        print("Process cancelled")
        return conn,account
    for i in Del_Arr:
        try:
            cursor.execute("DELETE FROM Booking WHERE BorrowID = ?", (i,))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Venue booking amendment", f"Failed to make amendment of booking ID {Target}, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"Error occurred. Reason: {e}")
            return conn,account
    conn.commit()
    print(f"Deleted {cursor.rowcount} tickets")
    conn.close()
    return conn,account

def VApproval(conn,account,Perm):  #Venue booking approval
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM Booking")
    List = cursor.fetchall() #Batch approval
    Arr = []
    A_Arr = []
    R_Arr = []
    YN = ""
    if List:
        for row in List:
            print(f"Borrow ID: {row[0]}, Account: {row[1]}, Room ID: {row[2]}, Date: {row[3]}, Duration: {row[4]}, Reason: {row[5]}, Approval: {row[6]}, Notes: {row[7]}")
    while True:
        Approve = input("Enter the Booking ID to have the approval. Type 'End' or 'end' to complete: ")
        SQL_Injection_Ch(Approve, account)
        if Approve == "End" or Approve == "end" or Approve == "":
            break
        cursor.execute("SELECT EXISTS(SELECT 1 FROM Booking WHERE BorrowID = ?)", (Approve,))
        Check = cursor.fetchone()[0]
        if Check:
            print(Approve)
            Arr += [Approve]
            YN = ""
            while YN != "Y" and YN != "y" and YN != "N" and YN != "n":
                YN = input(f"Enter the approval verdict of booking {Approve}. Type 'Y' for approve and 'N' for not approve: ")
                SQL_Injection_Ch(YN, account)
                if YN == "Y" or YN == "y":
                    A_Arr += ["Approved"]
                    Notes = input("Enter the note for the user trying to make this booking. You can leave this blank if nothing to inform: ")
                    SQL_Injection_Ch(Notes, account)
                    if Notes == "":
                        R_Arr += ["N/A"]
                    else:
                        R_Arr += [Notes]
                elif YN == "N" or YN == "n":
                    A_Arr += ["Not approved"]
                    Notes = input("Enter the reason why the booking is not approved, adviced not to leave blank even you can: ")
                    SQL_Injection_Ch(Notes, account)    
                    if Notes == "":
                        R_Arr += ["N/A"]
                    else:
                        R_Arr += [Notes]
        else:
            print("Invalid Booking ID")
    for i in Arr:
        print(i)
    Confirm = input("Are you sure that you are going to approve these booking? Type 'Yay' for confirm and 'Nay' for cancel: ")
    if Confirm != "Yay" or Confirm == "Nay":
        conn.close()
        Arr = []
        print("Process cancelled")
        return conn,account,Perm
    for j in range(len(Arr)):
        try:
            cursor.execute("UPDATE Booking SET Approval = ?, Notes = ? WHERE BorrowID = ?", (A_Arr[j], R_Arr[j], Arr[j]))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Approved booking request, ID: {Arr[j]}"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Venue booking approval", f"Failed to approve venue booking request {Approve}, reason: {e}"))
            conn.commit()
            conn.close()
            Arr = []
            print(f"Error occurred. Reason: {e}")
            return conn,account,Perm
    conn.commit()
    conn.close()
    print("Booking approval successfully")
    return conn,account,Perm

def VBooking_DA(conn,account,Perm): #Delete arbitrary tickets
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM Booking")
    Result1 = cursor.fetchall()
    if Result1:
        for i in Result1:
            print(f"Borrow ID: {i[0]}, Account: {i[1]}, Room ID: {i[2]}, Date: {i[3]}, Duration: {i[4]}, Reason: {i[5]}, Approval: {i[6]}, Notes: {i[7]}")
    Arr = []
    while True:
        Target = input("Enter the target booking ID to have it removed. Type 'End' or 'end' to finish: ")
        if Target == 'End' or Target == 'end':
            break
        cursor.execute("SELECT EXISTS (SELECT 1 FROM Booking WHERE BorrowID = ?)", (Target,))
        FResult = cursor.fetchone()[0]
        if FResult:
            print(f"Ticket ID {Target} has been added to the list of deletion")
            Arr += [Target]
        else:
            print("Booking ID not found")
    for j in Arr:
        print(j)
    Confirm = input("Are you sure you are going to delete the tickets listed above? Type 'Yay' for confirm and 'Nay' for decline: ")
    if Confirm != "Yay" or Confirm == "Nay":
        return
    for k in range(len(Arr)):
        try:
            cursor.execute("DELETE FROM Booking WHERE BorrowID = ?", (Arr[k],))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Deleted booking {Arr[k]}"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Arbitrary venue booking request removal", f"Unable to remove {Arr[k]} from venue booking request, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"Error occuared, reason: {e}")
            return
    conn.commit()
    conn.close()
    print(f"{cursor.rowcount} venue booking request(s) have been removed")
    return conn,account,Perm

def VBooking_Menu(conn,account,Perm):
    print("----------This menu is for venue booking----------")
    print()
    print("1: Book a venue")
    print("2: Check for your own booking request")
    print("3: Amend the venue to be booked")
    print("4: Amend the date/period of booking a venue")
    print("5: Batch delete venue booking request")
    print()
    print("--------------------------------------------------")
    if Perm != "L0":
        print("(WIP)")
    print("E: Return to main menu")
    while True:
        Options = input("Enter the options: ")
        if Options == "1":
            Venue_booking(conn,account)
        elif Options == "2":
            VBCheck(conn,account)
        elif Options == "3":
            VAdj(conn,account)
        elif Options == "4":
            VDTAdj(conn,account)
        elif Options == "5":
            VB_Del(conn,account)
        else:
            return conn,account,Perm

    

#---------------------------------------------------------------------

def R_Damage(conn,account):
    conn=cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT BID, items, amount FROM Borrow WHERE acc_name = ?", (account,))
    List = cursor.fetchall()
    if List:
        for row in List:
            print(row)
    RDI = input("Enter the Borrow ID of the items which is damaged: ")
    SQL_Injection_Ch(RDI, account)
    RDIA = int(input("Enter the amount of items damaged: "))
    SQL_Injection_Ch(str(RDIA), account)
    RDR = input("Please describe when you discovered it's damaged and how it's damaged: ")
    SQL_Injection_Ch(RDR, account)
    Confirm = input("Are you sure you are going to open this ticket? Type 'Yay' for confirm and 'Nay' for no: ")
    SQL_Injection_Ch(Confirm, account)
    if Confirm != 'Yay':
        conn.close()
        conn.commit()
        print("ticket opening operation cancelled, redirecting back to main menu")
        return conn,account
    RDID = string.ascii_letters + string.digits
    RDID = ' '.join(random.choices(RDID, k = 20))
    Resolved = "Not resolved"
    Comments = "N/A"
    try:
        cursor.execute("INSERT INTO damage_rep (RID, acc_name, items, amount, reason, resolved, comment) VALUES (?, ?, ?, ?, ?, ?, ?)", (RDID, account, RDI, RDIA, RDR, Resolved, Comments,))
        cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", ("N/A", account, f"Created ticket {RDID} regarding to damage report"))
    except sqlite3.Error:
        print("error occurred")
        conn.close()
        return conn,account
    conn.commit()
    conn.close()
    print(f"Ticket for reporting damages number {RDID} has been sucessfully created")
    return conn,account

def Check_RD(conn,account):
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM damage_rep WHERE acc_name = ?", (account,))
    List = cursor.fetchall()
    print(f"----------{account}'s item damage tickets list----------")
    if List:
        for row in List:
            print(f"Ticket ID: {row[0]}, Date: {row[1]}, Account: {row[2]}, Items: {row[3]}, Amount: {row[4]}, Reason: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    while True:
        Back = input("would u like to return to main menu? Type 'Y' for yes: ")
        SQL_Injection_Ch(Back, account)
        if Back == "Y":
            break
    conn.close()
    return conn,account

def Close_RD(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM damage_rep WHERE acc_name = ?", (account,))
    List = cursor.fetchall()
    if List:
        for row in List:
            print(f"Ticket ID: {row[0]}, Date: {row[1]}, Account: {row[2]}, Items: {row[3]}, Amount: {row[4]}, Reason: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    TtC = input("Which ticket would u like to close? Enter the RID: ")
    RtC = input("Why would you close this ticket?: ")
    Confirm = input("Are you sure you are going to close this ticket? Either type 'Y' or 'N': ")
    SQL_Injection_Ch(TtC, account)
    SQL_Injection_Ch(RtC, account)
    SQL_Injection_Ch(Confirm, account)
    if Confirm != 'Y':
        conn.close()
        print("Redirecting to main menu")
        return conn,account
    try:
        cursor.execute("UPDATE damage_rep SET resolved = ?, comment = ? WHERE RID = ?", ("Closed", RtC, TtC,))
        cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", ("N/A", account, f"Closed Damage Report Ticket {TtC}, reason: {RtC}"))
        conn.commit()
        conn.close()
        print(f"Ticket number {TtC} is closed by ticket raiser")
    except sqlite3.Error as e:
        cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Close a damage report ticket", f"Failed to close damage report ticket {TtC}, reason: {e}"))
        print(f"Error occurred. Reason: {e}")
        conn.commit()
        conn.close()
    return conn,account,Perm

def Delete_RD(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM damage_rep WHERE acc_name = ? AND resolved = 'Closed'", (account,))
    List = cursor.fetchall()
    print("The following list shows the tickets that have been resolved and can be deleted: ")
    if List:
        for row in List:
            print(f"Ticket ID: {row[0]}, Date: {row[1]}, Account: {row[2]}, Items: {row[3]}, Amount: {row[4]}, Reason: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    Del_Arr = []
    while True:
        Del = input("Enter the ticket ID to have the resolved tickets deleted. Type 'End' or 'end' to complete: ")
        SQL_Injection_Ch(Del, account)
        if Del == "End" or Del == 'end':
            break
        else:
            Del_Arr += [Del]
    Confirm = input("Are you sure you are going to have these tickets removed? Type 'Yay' for confirm and 'Nay' or leave blank for cancel: ")
    if Confirm != "Yay":
        print("Process cancelled")
        print("Redirecting back to main menu")
        Del_Arr = []
        conn.close()
        return conn,account
    try:
        for i in Del_Arr:
            cursor.execute("DELETE FROM damage_rep WHERE RID = ? AND acc_name = ?", (i, account,))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", ("N/A", account, f"Deleted Damage Report Ticket {i}"))
        print("Resolved ticket deleted")
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Delete a damage report ticket", f"Failed to delete damage report ticket {Del}, reason: {e}"))
        print(f"Error occurred. Reason: {e}")
        conn.commit()
        conn.close()
    Del_Arr = []
    return conn,account

def Close_RD_Arb(conn,account,Perm):
    conn=cndb()
    if Perm == "L0":
        print("Warning! You don't have permission to use this feature. If you believe it is caused by an error, please contact admin")
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM damage_rep")
    List = cursor.fetchall()
    print("----------Ticket list for reporting damaged borrowed items----------")
    if List:
        for row in List:
            print(f"Ticket ID: {row[0]}, Date: {row[1]}, Account: {row[2]}, Items: {row[3]}, Amount: {row[4]}, Reason: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    Close_Arr = []
    Close_Arr_R = []
    while True:
        Close = input("Enter the ticket ID to be closed. Type 'End' or 'end' to complete: ")
        SQL_Injection_Ch(Close, account)
        if Close == "End" or Close == "end":
            break
        else:
            cursor.execute("SELECT EXISTS(SELECT 1 FROM damage_rep WHERE RID = ?)",(Close,))
            Check = cursor.fetchone()[0]
            if Check:
                Close_Arr += [Close]
            else:
                print("Invalid input")
        Close_Reason = input(f"Enter the reason why ticket ID {Close} needs to be closed: ")
        SQL_Injection_Ch(Close_Reason, account)
        Close_Arr_R += [Close_Reason]
    for i in range(len(Close_Arr)):
        try:
            cursor.execute("UPDATE damage_rep SET resolved = ?, comment = ? WHERE RID = ?", ("Closed", Close_Arr_R[i], Close_Arr[i],))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Closed Report Damage Ticket {Close_Arr[i]}, reason: {Close_Arr_R[i]}"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Closing a damage report ticket", f"Failed to close damage report ticket {Close}, reason: {e}"))
            print(f"Error occurred. Reason: {e}")
            conn.commit()
            conn.close()
            return conn,account,Perm
    conn.commit()
    conn.close()
    print("Tickets successfully closed")
    return conn,account,Perm

def Delete_RD_Arb(conn,account,Perm):
    conn=cndb()
    if Perm == "L0":
        print("Warning! You don't have permission to use this feature. If you believe it is caused by an error, please contact admin.")
        return conn,account,Perm
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM damage_rep")
    List = cursor.fetchall()
    print("----------Ticket list for reporting damaged borrowed items----------")
    if List:
        for row in List:
            print(f"Ticket ID: {row[0]}, Date: {row[1]}, Account: {row[2]}, Items: {row[3]}, Amount: {row[4]}, Reason: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    Del_Arr = []
    while True:
        Del = input("Enter the ticket ID to delete the tickets. Type 'End' or 'end' to complete: ")
        SQL_Injection_Ch(Del, account)
        if Del == "End" or Del == "end":
            break
        else:
            cursor.execute("SELECT EXISTS(SELECT 1 FROM damage_rep WHERE RID = ?)",(Del,))
            Check = cursor.fetchone()[0]
            if Check:
                Del_Arr += [Del]
            else:
                print("Ticket ID not found")
    Confirm = input("Are you sure you are going to batch delete these tickets? This action is irreversable, type 'Yay' for continue, leave blank for return: ")
    SQL_Injection_Ch(Confirm, account)
    if Confirm != "Yay":
        print("Process cancelled")
        conn.close()
        return conn,account,Perm
    for i in Del_Arr:
        try:
            cursor.execute("DELETE FROM damage_rep WHERE RID = ?", (i,))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Deleted Report Damage Ticket {i}"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Delete a damage report ticket", f"Failed to delete damage report ticket {Del}, reason: {e}"))
            conn.commit()
            conn.close()
            Del_Arr = []
            print(f"Error occurred. Reason: {e}")
            break
    conn.commit()
    conn.close()
    print("Tickets batch deleted")
    Del_Arr = []
    return conn,account,Perm

def Check_RD_Admin(conn,account,Perm):
    conn=cndb()
    if Perm == "L0":
        print("Access denied: your permission is not high enough")
        return conn,account,Perm
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM damage_rep")
    List = cursor.fetchall()
    print("----------List of all tickets related to damage report----------")
    if List:
        for row in List:
            print(f"Ticket ID: {row[0]}, Date: {row[1]}, Account: {row[2]}, Items: {row[3]}, Amount: {row[4]}, Reason: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    while True:
        Back = input("Would u like to return to menu? Type 'Yay' for yes: ")
        SQL_Injection_Ch(Back, account)
        if Back == "Yay":
            break
    conn.close()
    return conn,account,Perm

def Manual_stock(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn = cndb()
    cursor = conn.cursor()
    Items = input("Enter the items to have the quantity changed: ")
    SQL_Injection_Ch(Items, account)
    cursor.execute("SELECT EXISTS(SELECT 1 FROM available WHERE items = ?)", (Items,))
    Check = cursor.fetchone()[0]
    Num = 0
    if Check:
        try:
            cursor.execute("SELECT IA FROM available WHERE items = ?", (Items,))
            Sum = int(cursor.fetchone()[0])
            while True:
                Num = int(input("Enter the number of the quantity of the item to commit quantity adjustment, enter negative number for some items have been taken away: "))
                SQL_Injection_Ch(str(Num), account)
                if Sum - Num < 0:
                    print("Invalid input: Number after manual adjustment cannot be smaller than 0")
                else:
                    break
        except ValueError:
            print("Invalid input, can only be number") 
        try:
            cursor.execute("UPDATE available SET IA = IA + ? WHERE items = ?", (Num, Items))   
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Quantity of {Items} has been adjusted"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Manual stocking", f"Failed to adjust quantity of item {Items}, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"Error occurred. Reason: {e}")
            return conn,account,Perm      
    else:
        while not Num > 0:
            try:
                Num = int(input("Enter the number of the quantity of the item to commit quantity adjustment, can only be numbers larger than 0: "))
                SQL_Injection_Ch(str(Num), account)
            except ValueError:
                print("Invalid input, can only be number")
        try:
            cursor.execute("INSERT INTO available (items, IA) VALUES (?, ?)", (Items, Num,))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"New item {Items} has been introduced with quantity of {Num} stocked"))
        except sqlite3.Error as G:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Manual stocking", f"Failed to manual stock item {Items}, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"Error occurred. Reason: {G}")
        conn.commit()
        conn.close()
        print("Quantity adjustment success")
        return conn,account,Perm

def Manual_Remove(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT items FROM available")
    List = cursor.fetchall()
    if List:
        for row in List:
            print(f"{row[0]}")
    Re_Arr = []
    while True:
        Remove = input("Enter the items you wish to have it removed. Type 'End' or 'end' to finish: ")
        SQL_Injection_Ch(Remove, account)
        if Remove == "End" or Remove == "end" or Remove == "":
            break
        cursor.execute("SELECT EXISTS(SELECT 1 FROM available WHERE items = ?)",(Remove,))
        Check = cursor.fetchone()[0]
        if Check:
                Re_Arr += [Remove]
        else:
                print("Invalid item")
    for i in Re_Arr:
        print(i)
    Confirm = input("Confirm to have the items above removed from the available list? Type 'Yay' for confirm and 'Nay' for cancel: ")
    SQL_Injection_Ch(Confirm, account)
    if Confirm != "Yay" or Confirm == "Nay":
        conn.close()
        Re_Arr = []
        print("Process cancelled")
        return conn,account,Perm
    for j in range(len(Re_Arr)):
        try:
            cursor.execute("DELETE FROM available WHERE items = ?", (Re_Arr[j],))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", ("N/A", account, f"Removed {Re_Arr[j]} from the stock",))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Manual stocking", f"Failed to manual unstock item {Remove}, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"Error occurred. Reason: {e}")
            return conn,account,Perm
    conn.commit()
    conn.close()
    print("Items removal completed")
    return conn,account,Perm

def RDM(conn,account,Perm):
  while True:
    print("-----Welcome to Report Damage Menu-----")
    print()
    print("Before continue, please read the following carefully to avoid confusion")
    print("1: This function can ONLY be used for reporting damages of borrowing items if you receive damaged items or the items are damaged during borrowing")
    print("2: Please speak out the truth during the report")
    print("3: abusing this feature or the items returned are found to have damages without being reported will result in consquences (targeted for student users)")
    print()
    print("-----Options-----")
    print()
    print("1: Report for items damage")
    print("2: Check for tickets status")
    print("3: Close tickets")
    print("4: Delete tickets")
    if Perm != "L0":
        print("-----Admin Panel-----")
        print("5: Resolve/close an arbitrary ticket")
        print("6: Delete an arbitrary ticket")
        print("7: Check all the status of tickets")
        print("8: Manual stocking items/item types")
        print("9: Manual take away items/item types")
    print("E: return to main menu")
    print()
    print("--------------------------------------")
    Options = input("Enter the option: ")
    if Options == "1":
        R_Damage(conn,account)
    elif Options == "2":
        Check_RD(conn,account)
    elif Options == "3":
        Close_RD(conn,account,Perm)
    elif Options == "4":
        Delete_RD(conn,account,Perm)
    elif Options == "5":
        Close_RD_Arb(conn,account,Perm)
    elif Options == "6":
        Delete_RD_Arb(conn,account,Perm)
    elif Options == "7":
        Check_RD_Admin(conn,account,Perm)
    elif Options == "8":
        Manual_stock(conn,account,Perm)
    elif Options == "9":
        Manual_Remove(conn,account,Perm)
    else:
        return conn,account,Perm

#---------------------------------------------------------------------

def O_Ticket(conn,account):
    conn=cndb()
    cursor=conn.cursor()
    print("---------------------------------------------------")
    print()
    print("Ticket type:")
    print("1: Request for mechancial help")
    print("2: Request for technical software help")
    print("3: Request for technical hardware help")
    print("4: Request for networking help")
    print("5: Misc")
    print()
    print("---------------------------------------------------")
    Type_Arr = ["1", "2", "3", "4", "5"]
    Type = ""
    while Type not in Type_Arr:
        Type = input("Which type of ticket do you want this ticket to be?: ")
        if Type in Type_Arr:
            break
        else:
            print("Invalid ticket type")
    Reason = input("Describe the situation. Describe as much as you can about the situation: ")
    SQL_Injection_Ch(Reason, account)
    Location = input("Enter the location where you request for help: ")
    SQL_Injection_Ch(Location, account)
    Resolve = "Not resolved"
    Confirm = input("Are you sure you are going to raise this ticket?: Type 'Yay' for yes and 'Nay' for cancel: ")
    SQL_Injection_Ch(Confirm, account)
    if Confirm != "Yay":
        conn.close()
        print("Raise ticket cancelled, returning to main menu: ")
        return conn,account
    TID = string.ascii_letters + string.digits
    TID = ' '.join(random.choices(TID, k = 40))
    try:
        cursor.execute("INSERT INTO tickets (acc_name, TID, type, location, issue, resolved, comment) VALUES (?, ?, ?, ?, ?, ?, ?)", (account, TID, Type, Location, Reason, Resolve, "N/A",))
        cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", ("N/A", account, f"Raised ticket {TID}"))
    except sqlite3.Error as e:
        cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Raise a general ticket", f"Failed to raise ticket {TID}, reason: {e}"))
        conn.commit()
        conn.close()
        print(f"Error occurred. Reason: {e}")
        return conn,account
    conn.commit()
    conn.close()
    print("Ticket raisen successfully")
    return conn,account

def Check_Ticket(conn,account):
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM tickets WHERE acc_name = ?", (account,))
    List = cursor.fetchall()
    print(f"----------List of ticket made by {account}----------")
    if List:
        for row in List:
            print(f"Ticket ID: {row[1]}, Account: {row[0]}, Type: {row[2]}, Date: {row[3]}, Location: {row[4]}, Issue: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    while True:
        Back = input("Would you like to return to menu? Type 'Yay' for return to menu: ")
        if Back == "Yay":
            conn.close()
            print("Returning to menu")
            return conn,account

def Close_Ticket(conn,account):
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM tickets WHERE acc_name = ?", (account,))
    List = cursor.fetchall()
    print(f"----------List of ticket made by {account}----------")
    if List:
        for row in List:
            print(f"Ticket ID: {row[1]}, Account: {row[0]}, Type: {row[2]}, Date: {row[3]}, Location: {row[4]}, Issue: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    Remove_Arr = []
    Remove_R_Arr = []
    while True:
        Remove = input("Enter the ticket ID to have the ticket closed. Type 'End' or 'end' to complete: ")
        SQL_Injection_Ch(Remove, account)
        if Remove == "End" or Remove == "end" or Remove == "":
            break
        cursor.execute("SELECT EXISTS(SELECT 1 FROM tickets WHERE TID = ?)",(Remove,))
        Check = cursor.fetchone()[0]
        if Check:
            Remove_Arr += [Remove]
            Remove_R_Arr += [input(f"Enter the reason why you want to close {Remove}: ")]
            SQL_Injection_Ch(Remove_R_Arr[-1], account)
        else:
            print("Invalid ticket ID")
    while True:
        Confirm = input("Are you sure you are going to close these tickets? You can reopen anytime if necessary. Type 'Yay' for close and 'Nay' for cancel: ")
        if Confirm != "Yay":
            conn.close()
            Remove_Arr = []
            Remove_R_Arr = []
            print("Process cancelled")
            return conn,account
        else:
            break
    for i in range(len(Remove_Arr)):
        try:
            cursor.execute("UPDATE tickets SET resolved = ?, comment = ? WHERE acc_name = ? AND TID = ?", ("Closed by ticket raiser", Remove_R_Arr[i], account, Remove_Arr[i],))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", ("N/A", account, f"Closed ticket {Remove_Arr[i]}, reason: {Remove_R_Arr[i]}"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Close a general ticket", f"Failed to close general ticket {Remove}, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"Error occurred. Reason: {e}")
            return conn,account
    conn.commit()
    conn.close()
    print("Tickets closed successfully")
    Remove_Arr = []
    Remove_R_Arr = []
    return conn,account

def Reopen_Ticket(conn,account):
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM tickets WHERE resolved IN ('Closed by ticket raiser','Resolved') AND acc_name = ?", (account,))
    List = cursor.fetchall()
    if List:
        for row in List:
            print(f"Ticket ID: {row[1]}, Account: {row[0]}, Type: {row[2]}, Date: {row[3]}, Location: {row[4]}, Issue: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    Arr = []
    while True:
        Reopen = input("Enter the ticket ID to have the ticket closed. Type 'End' or 'end' to complete: ")
        SQL_Injection_Ch(Reopen, account)
        if Reopen == "End" or Reopen == "end" :
            break
        cursor.execute("SELECT EXISTS(SELECT 1 FROM tickets WHERE TID = ? AND resolved IN ('Closed by ticket raiser','Resolved') AND acc_name = ?)",(Reopen, account,))
        Check = cursor.fetchone()[0]
        if Check:
            Arr += [Reopen]
        else:
            print("Invalid ticket ID")
    Confirm = input("Are you sure you are going to reopen these tickets? You can reopen anytime if necessary. Type 'Yay' for close and 'Nay' for cancel: ")
    if Confirm != "Yay":
        conn.close()
        Arr = []
        print("Process cancelled")
        return conn,account
    for i in Arr:
        try:
            cursor.execute("UPDATE tickets SET resolved = 'Not resolved' WHERE TID = ?", (i,))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", ("N/A", account, f"Reopened ticket {i}"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Reopen a general ticket", f"Failed to reopen ticket {Reopen}, reason: {e}"))
            conn.commit()
            conn.close()
            Arr = []
            print("Error occurred")
            return conn,account
    conn.commit()
    conn.close()
    print("Tickets reopened successfully")
    return conn,account

def C_Ticket_Arb(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    Ticket_Arr = []
    Ticket_R_Arr = []
    cursor.execute("SELECT * FROM tickets WHERE resolved = 'Not resolved'")
    List = cursor.fetchall()
    if List:
        for row in List:
            print(f"Ticket ID: {row[1]}, Account: {row[0]}, Type: {row[2]}, Date: {row[3]}, Location: {row[4]}, Issue: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    while True:
        CT = input("Enter the ticket ID to have that tickets closed: ")
        SQL_Injection_Ch(CT, account)
        if CT == "End" or CT == "end":
            break
        cursor.execute("SELECT EXISTS(SELECT 1 FROM tickets WHERE TID = ?)",(CT,))
        Check = cursor.fetchone()[0]
        if Check:
            Ticket_Arr += [CT]
            Ticket_R_Arr += [input(f"Enter the reason why you want to close {CT}: ")]
            SQL_Injection_Ch(Ticket_R_Arr[-1], account)
        else:
            print("Invalid ticket ID")
    for i in Ticket_Arr:
        print(i)
    Confirm = input("Are you sure you are going to close the tickets above? Type 'Yay' for confirm and 'Nay' for cancel: ")
    if Confirm != "Yay":
        conn.close()
        Ticket_Arr = []
        Ticket_R_Arr = []
        print("Close ticket process cancelled")
        return conn,account,Perm
    for j in range(len(Ticket_Arr)):
        try:
            cursor.execute("UPDATE tickets SET resolved = ?, comment = ? WHERE TID = ?", ("Resolved", Ticket_R_Arr[j], Ticket_Arr[j],))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Closed ticket {Ticket_Arr[j]}, reason: {Ticket_R_Arr[j]}"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Close a ticket", f"Failed to close ticket {CT}, reason: {e}"))
            conn.commit()
            conn.close()
            Ticket_Arr = []
            Ticket_R_Arr = []
            print(f"Error occurred. Reason: {e}")
            return conn,account,Perm
    conn.commit()
    conn.close()
    print("Ticket(s) closed successfully")
    return conn,account,Perm

def VA_Tickets(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM tickets")
    List = cursor.fetchall()
    print("----------General tickets list----------")
    print()
    if List:
        for row in List:
            print(f"Ticket ID: {row[1]}, Account: {row[0]}, Type: {row[2]}, Date: {row[3]}, Location: {row[4]}, Issue: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    conn.close()
    print()
    return conn,account,Perm

def DA_Tickets(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    Ticket_Arr = []
    cursor.execute("SELECT * FROM tickets")
    List = cursor.fetchall()
    print("----------Tickets list----------")
    print()
    if List:
        for row in List:
            print(f"Ticket ID: {row[1]}, Account: {row[0]}, Type: {row[2]}, Date: {row[3]}, Location: {row[4]}, Issue: {row[5]}, Resolved: {row[6]}, Comments: {row[7]}")
    while True:
        DT = input("Enter the ticket ID to have that tickets deleted: ")
        SQL_Injection_Ch(DT, account)
        if DT == "End" or DT == "end":
            break
        cursor.execute("SELECT EXISTS(SELECT 1 FROM tickets WHERE TID = ?)",(DT,))
        Check = cursor.fetchone()[0]
        if Check:
            Ticket_Arr += [DT]
        else:
            print("Invalid ticket ID")
    for i in Ticket_Arr:
        print(i)
    Confirm = input("Are you sure you are going to delete these tickets listed above? Type 'Yay' for confirm and 'Nay' for cancel")
    if Confirm != "Yay":
        conn.close()
        Ticket_Arr = []
        print("Process cancelled")
        return conn,account,Perm
    for j in Ticket_Arr:
        try:
            cursor.execute("DELETE FROM tickets WHERE TID =?", (j,))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Removed ticket {j}"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Delete a general ticket", f"Failed to delete general ticket {DT}, reason: {e}"))
            conn.commit()
            conn.close()
            Ticket_Arr = []
            print(f"Error occurred. Reason: {e}")
            return conn,account,Perm
    conn.commit()
    conn.close()
    print("Target tickets deleted")
    return conn,account,Perm



def Ticket_AM(conn,account,Perm):
    conn=cndb()
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    print("----------Welcome to General Ticketing Admin Panel----------")
    print()
    print("1: Close arbitrary ticket(s)")
    print("2: View all tickets")
    print("3: Delete arbitrary ticket(s)")
    print("E: Return")
    print()
    print("------------------------------------------------------------")
    Opt_list = ["1", "2", "3", "E"]
    while True:
        Options = input("Enter the options: ")
        if Options in Opt_list:
            break
        else:
            print("Invalid options")
    if Options == "1":
        C_Ticket_Arb(conn,account,Perm)
    elif Options == "2":
        VA_Tickets(conn,account,Perm)
    elif Options == "3":
        DA_Tickets(conn,account,Perm)
    else:
        return conn,account,Perm


def General_Ticket_menu(conn,account,Perm):
  while True:
    print("----------Welcome to General Ticketing Menu----------")
    print()
    print("This ticketing feature is for ticketing related to non-borrowed-items damage report or misc")
    print()
    print("----------Please select the following options----------")
    print()
    print("1: Open a ticket")
    print("2: Check for your tickets' status")
    print("3: Close your own specific tickets")
    print("4: Reopen tickets")
    print()
    print("-----------------------------------------------------")
    if Perm != "L0":
        print("5: Open admin panel")
    print("E: Return to the main menu")
    Options = input("Enter the option: ")
    if Options == "1":
        O_Ticket(conn,account)
    elif Options == "2":
        Check_Ticket(conn,account)
    elif Options == "3":
        Close_Ticket(conn,account)
    elif Options == "4":
        Reopen_Ticket(conn,account)
    elif Options == "5":
        Ticket_AM(conn,account,Perm)
    else:
        return conn,account,Perm

#---------------------------------------------------------------------

def Ban(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT acc_name FROM Logins")
    List = cursor.fetchall()
    print("Account list:")
    if List:
        for row in List:
            print(row)
    B_Arr = []
    BR_Arr = []
    BD_Arr = []
    while True:
        B_Acc = input("Enter the account name to ban the user. Type 'End' or 'end' to complete: ")
        SQL_Injection_Ch(B_Acc, account)
        if B_Acc == "B_Account" or B_Acc == account:
            print("This account is unbannable/Feature of banning yourself is disabled")
        else:
            if B_Acc == "End" or B_Acc == "end":
                break
            cursor.execute("SELECT EXISTS(SELECT 1 FROM Logins WHERE acc_name = ?)",(B_Acc,))
            Check = cursor.fetchone()[0]
            if Check:
                B_Arr += [B_Acc]
                BR_Arr += [input(f"Enter the reason why you want to close {B_Acc}: ")]
                SQL_Injection_Ch(BR_Arr[-1], account)
                BD_Arr += [input("Enter the day where the user can re-activate the account (Input as YYYY-MM-DD format, if it's a permanent termination, just enter 'N/A'): ")]
                SQL_Injection_Ch(BD_Arr[-1], account)
            else:
                print("Invalid account name")
    for i in B_Arr:
        print(i)
    Confirm = input("Are you sure you are going to terminate the users listed above? Type 'Yay' for confirm and 'Nay' for cancel: ")
    if Confirm != "Yay":
        conn.close()
        B_Arr = []
        BR_Arr = []
        print("Process cancelled")
        return conn,account
    for j in range(len(B_Arr)):
        try:
            cursor.execute("UPDATE Logins SET perm = ? WHERE acc_name = ?", ("Banned", B_Arr[j]))
            cursor.execute("INSERT INTO Ban_log (acc_name, reason, duration) VALUES (?, ?, ?)", (B_Arr[j], BR_Arr[j], BD_Arr[j],))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, B_Arr[j], "Ban",))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Moderation", f"Failed to terminate account {B_Acc}, reason: {e}"))
            conn.commit()
            conn.close()
            B_Arr = []
            BR_Arr = []
            BD_Arr = []
            print(f"Error occurred. Reason: {e}")
            return(conn,account)
    conn.commit()
    conn.close()
    print("User(s)' account have been successfully terminated")
    return conn,account

def U_Ban(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM Ban_log")
    UB_Arr = []
    while True:
        UB_Acc = input("Enter the account name to unban the user. Type 'End' or 'end' to complete: ")
        SQL_Injection_Ch(UB_Acc, account)
        if UB_Acc == "End" or UB_Acc == "end":
            break
        cursor.execute("SELECT EXISTS(SELECT 1 FROM Ban_log WHERE acc_name = ?)",(UB_Acc,))
        Check = cursor.fetchone()[0]
        if Check:
            UB_Arr += [UB_Acc]
        else:
            print("Invalid account name")
    for i in UB_Arr:
        print(i)
    Confirm = input("Are you sure you are going to unban the users listed above? Type 'Yay' for confirm and 'Nay' for cancel (Warning! Accounts with ban lifted will have permission defaulted to 'L0'): ")
    if Confirm != "Yay":
        conn.close()
        UB_Arr = []
        print("Process cancelled")
        return conn,account
    for j in UB_Arr:
        try:
            SQL_Injection_Ch(j, account)
            cursor.execute("DELETE FROM Ban_log WHERE acc_name = ?", (j,))
            cursor.execute("UPDATE Logins SET perm = ? WHERE acc_name = ?", ("L0", j,))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, j, "Ban lift",))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Moderation", f"Failed to lift the ban of account {j}, reason: {e}"))
            conn.commit()
            conn.close()
            UB_Arr = []
            print(f"Error occurred. Reason: {e}")
            return conn,account
    conn.commit()
    conn.close()
    print("Accounts unbanned")
    return conn,account

def VTA(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM Ban_log")
    List = cursor.fetchall()
    print("List of terminated account: ")
    if List:
        for row in List:
            print(row)
    return conn,account

def VU_Audit(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT acc_name FROM Logins")
    List = cursor.fetchall()
    if List:
        for row in List:
            print(f"{row[0]}")
    Target = input("Enter the username to check the moderation history: ")
    SQL_Injection_Ch(Target, account)
    if Target == "all" or Target == "All":
        cursor.execute("SELECT * FROM Audit_log WHERE target <> 'N/A'")
        List3 = cursor.fetchall()
        if List:
            for j in List3:
                print(f"Moderator: {j[0]}, Target: {j[1]}, Action: {j[2]}, Date: {j[3]}")
        conn.close()
        return conn,account
    else:
        cursor.execute("SELECT EXISTS(SELECT 1 FROM Logins WHERE acc_name = ?)",(Target,))
        Check = cursor.fetchone()[0]
        if Check:
            cursor.execute("SELECT * FROM Audit_log WHERE target = ?", (Target,))
            List2 = cursor.fetchall()
            if List2:
                for i in List2:
                    print(f"Moderator: {i[0]}, Target: {i[1]}, Action: {i[2]}, Date: {i[3]}")
            else:
                print("No moderation history record can be found in this user")
            conn.close()
            return conn,account
        else:
            print("Invalid account name")
            conn.close()
            return conn,account

def C_Audit(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    print("WARNING! This function is for removing moderation history in audit log and complete this process may result in untracable history! Continue? Type 'Yay' for continue and 'Nay' for return to menu: ")
    Confirm1 = input()
    if Confirm1 != "Yay":
        conn.close()
        print("Task cancelled")
        return conn,account
    TDate = input("Enter the date where you want to purge older moderation history. Enter it in YYYY-MM-DD format: ")
    SQL_Injection_Ch(TDate, account)
    Confirm2 = input(f"Are you sure you are going to purge moderation history until {TDate}? Type 'Yay' for continue and 'Nay' for return to menu")
    if Confirm2 != "Yay":
        conn.close()
        print("Task cancelled")
        return conn,account
    try:
        cursor.execute("DELETE FROM Audit_log WHERE date < ?", (TDate,))
        cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Purged moderation histories below {TDate}, number of {cursor.rowcount} moderation histories has been purged",))
    except sqlite3.Error as e:
        cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Moderatioin", f"Failed to purge {cursor.rowcount} moderation histories, reason: {e}"))
        conn.commit()
        conn.close()
        print(f"Error occurred: Reason: {e}")
        return conn,account
    print("To keep the transparency, even deleting moderation history will have this action recorded in audit_log")
    conn.commit()
    print(f"Successfully purged {cursor.rowcount} record(s)")
    conn.close()
    return conn,account

def D_Acc(conn,account,Perm):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT acc_name FROM Logins WHERE perm IN ('L0','L1','L2')")
    List = cursor.fetchall()
    if List:
        for row in List:
            print(f"{row[0]}")
    P_Acc_Arr = []
    while True:
        P_Acc = input("Enter the username to have the account deleted. Type 'End' or 'end' to complete: ")
        SQL_Injection_Ch(P_Acc, account)
        if P_Acc == "End" or P_Acc == 'end':
            break
        cursor.execute("SELECT EXISTS(SELECT 1 FROM Logins WHERE acc_name = ?)",(P_Acc,))
        Check = cursor.fetchone()[0]
        if Check:
            P_Acc_Arr += [P_Acc]
        else:
                print("Invalid username")
    print("------------------------------")
    for i in P_Acc_Arr:
        print(i)
    print("------------------------------")
    Confirm = input("Are you sure you are going to delete these accounts? Type 'Yay' for continue and 'Nay' for cancel: ")
    print("------------------------------")
    if Confirm != "Yay" or Confirm == "Nay":
        conn.close()
        print("Action cancelled")
        print()
        return conn,account
    for j in P_Acc_Arr:
        try:
            cursor.execute("DELETE FROM Logins WHERE acc_name = ?", (j,))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, j, f"Deleted account {j}"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Moderation", f"Failed to delete account {P_Acc}, reason: {e}"))
            conn.commit()
            conn.close()
            print(f"Error occurred. Reason: {e}")
            return conn,account
    conn.commit()
    conn.close()
    print(f"{cursor.rowcount} account(s) haven been successfully deleted")
    if account in P_Acc_Arr:
        P_Acc_Arr = []
        os._exit(0) #Failsafe
    else:
        P_Acc_Arr = []
        return conn,account

def View_Acc_All(conn,account,Perm):
    if Perm == "L0" or Perm == "L1":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM Logins")
    List = cursor.fetchall()
    if List:
        for row in List:
            print(f"Account: {row[0]}, Password: {row[1]}, Permission level: {row[2]}")
    conn.close()
    return conn,account

def Elevate_Acc(conn,account,Perm):
    if Perm == "L0" or Perm == "L1":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT acc_name, perm FROM Logins")
    List = cursor.fetchall()
    print("----------Account list with permission----------")
    if List:
        for row in List:
            print(f"Account: {row[0]} Password: {row[1]}")
    PChange_Acc = []
    PChange_Perm = []
    while True:
        Target = input("Enter the target username to have the permission changed. Type 'End' or 'end' to complete: ")
        SQL_Injection_Ch(Target, account)
        if Target == 'End' or Target == 'end':
            break
        cursor.execute("SELECT EXISTS(SELECT 1 FROM Logins WHERE acc_name = ?)",(Target,))
        Check = cursor.fetchone()[0]
        if Check:
            PChange_Acc += [Target]
            P_Target = input(f"Enter the new permission of {Target}. 'L0' for regular user, 'L1' for technician, 'Root' for admin: ")
            SQL_Injection_Ch(P_Target, account)
            if P_Target != "L0" and P_Target != "L1" and P_Target != "Root":
                print("Invalid permission level")
            else:
                PChange_Perm += [P_Target]
        else:
            print("Invalid username")
    print("Are you sure you are going to change permission of following account(s) with following new permission?")
    for i in range(len(PChange_Acc)):
        print(PChange_Acc[i], PChange_Perm[i])
    print("--------------------")
    Confirm = input("Type 'Yay' for confirm and 'Nay' for cancel: ")
    if Confirm != "Yay" or Confirm == "Nay":
        conn.close()
        PChange_Acc = []
        PChange_Perm = []
        print("Task cancelled")
        return conn,account
    for j in range(len(PChange_Acc)):
        try:
            cursor.execute("UPDATE Logins SET perm = ? WHERE acc_name = ?", (PChange_Perm[j], PChange_Acc[j],))
            cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "Account permission adjustment", f"Adjusted permission of {PChange_Acc[j]} into {PChange_Perm[j]}"))
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Moderation", f"Failed to adjust permission of {PChange_Acc[j]}, reason: {e}"))
            conn.commit()
            conn.close()
            PChange_Acc = []
            PChange_Perm = []
            print(f"Error occurred. Reason: {e}")
            return conn,account,Perm
    conn.commit()
    conn.close()
    print(f"Adjusted amount of {cursor.rowcount} account's permission")
    return conn,account,Perm

def Ch_Error(conn,account,Perm):
    if Perm == "L0" or Perm == "L1":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    cursor=conn.cursor()
    cursor.execute("SELECT * FROM Error_log")
    List = cursor.fetchall()
    if List:
        for row in List:
            print(f"Account: {row[0]}, Location: {row[1]}, Error: {row[2]}, Date: {row[3]}")
    while True:
        Confirm = input("Would you like to return to main menu? Type 'Yay' for confirm")
        if Confirm == "Yay":
            conn.close()
            return conn,account,Perm

#---------------------------------------------------------------------       
#Create graphical/csv report
#--------------------------------------------------------------------- 
def G_Bor_I(conn,account,Perm,output_file = "Items_borrow.png"): #Graphical chart of number of borrow of items
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT av.items, COUNT(Bo.items) FROM available AS av INNER JOIN Borrow AS Bo ON av.items = Bo.items GROUP BY av.items")
    List = cursor.fetchall()
    Items = []
    Count = []
    if List:
        for row in List:
            Items += [row[0]]
            Count += [row[1]]
    else:
        print("Error occurred")
        conn.close()
        return 
    conn.commit()
    conn.close()
    NI = len(Items)
    Num_Items = len(Items)
    dynamic_height = max(5, NI * 0.45)
    with plt.xkcd(scale=1.1, length=100, randomness=2):
        fig, ax = plt.subplots(figsize=(10, dynamic_height))
        bars = ax.barh(Items,Count,color="#f10b0b",height=0.6)
        ax.set_title(f"Number of borrows of each items", fontsize=14, fontweight="bold", pad=15)
        ax.set_xlabel("Items", fontsize=11)
        ax.set_ylabel("Borrow", fontsize=11)
        if Count:
            max_Count = max(Count)
        else:
            max_Count = 0
        ax.set_xlim(0, max_Count * 1.18)
        ax.grid(axis="x", linestyle="--", alpha=0.6)
        ax.set_axisbelow(True)
        for bar in bars:
            width = bar.get_width()
            ax.text(
                width + (max_Count * 0.015), 
                bar.get_y() + bar.get_height() / 2.0,
                f"{width:,.2f}",
                va="center",
                ha="left",
                fontsize=9 if Num_Items > 15 else 10,
                fontweight="bold"
        )
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches="tight")
        print(f"Report successfully generated and saved to '{output_file}'")
        plt.show()

def G_Available(conn,account,Perm,output_file = "Item_Available.png"):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM available")
    List = cursor.fetchall()
    Items = []
    Count = []
    if List:
        for row in List:
            Items += [row[0]]
            Count += [row[1]]
    else:
        print("Error occurred")
        conn.close()
        return conn,account,Perm
    conn.commit()
    conn.close()
    IA = len(Items)
    Num_Items = len(Items)
    dynamic_height = max(5, IA * 0.45)
    with plt.xkcd(scale=1.1, length=100, randomness=2):
        fig, ax = plt.subplots(figsize=(10, dynamic_height))
        bars = ax.barh(Items,Count,color="#f10b0b",height=0.6)
        ax.set_title(f"Amount of available items (right now)", fontsize=14, fontweight="bold", pad=15)
        ax.set_xlabel("Items", fontsize=11)
        ax.set_ylabel("Amount", fontsize=11)
        if Count:
            max_Count = max(Count)
        else:
            max_Count = 0
        ax.set_xlim(0, max_Count * 1.18)
        ax.grid(axis="x", linestyle="--", alpha=0.6)
        ax.set_axisbelow(True)
        for bar in bars:
            width = bar.get_width()
            ax.text(
                width + (max_Count * 0.015), 
                bar.get_y() + bar.get_height() / 2.0,
                f"{width:,.2f}",
                va="center",
                ha="left",
                fontsize=9 if Num_Items > 15 else 10,
                fontweight="bold"
        )
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches="tight")
        print(f"Report successfully generated and saved to '{output_file}'")
        plt.show()

def G_Bor_V(conn,account,Perm,output_file = "Venue_booking.png"): #Graphical chart of number of venue booking
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT RoomID, COUNT(RoomID) FROM Booking ORDER BY RoomID")
    List = cursor.fetchall()
    Room = []
    Count = []
    if List:
        for row in List:
            Room += [row[0]]
            Count += [row[1]]
    else:
        print("Error occurred")
        conn.close()
        return conn,account,Perm
    conn.commit()
    conn.close()
    NB = len(Room)
    Num_Items = len(Room)
    dynamic_height = max(5, NB * 0.45)
    with plt.xkcd(scale=1.1, length=100, randomness=2):
        fig, ax = plt.subplots(figsize=(10, dynamic_height))
        bars = ax.barh(Room,Count,color="#f10b0b",height=0.6)
        ax.set_title(f"Number of bookings of each venues", fontsize=14, fontweight="bold", pad=15)
        ax.set_xlabel("Venue", fontsize=11)
        ax.set_ylabel("Number of booking", fontsize=11)
        if Count:
            max_Count = max(Count)
        else:
            max_Count = 0
        ax.set_xlim(0, max_Count * 1.18)
        ax.grid(axis="x", linestyle="--", alpha=0.6)
        ax.set_axisbelow(True)
        for bar in bars:
            width = bar.get_width()
            ax.text(
                width + (max_Count * 0.015), 
                bar.get_y() + bar.get_height() / 2.0,
                f"{width:,.2f}",
                va="center",
                ha="left",
                fontsize=9 if Num_Items > 15 else 10,
                fontweight="bold"
        )
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches="tight")
        print(f"Report successfully generated and saved to '{output_file}'")
        plt.show()

def G_Acc_Bor(conn,account,Perm,output_file = "Account_Borrow.png"):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn = cndb()
    cursor = conn.cursor()
    Account = []
    AA = False
    while True:
        while True:
            Fill = input("Enter the account to make it in the report, type 'All' to have all users into the report. Type 'End' or 'end' to complete: ")
            SQL_Injection_Ch(Fill,account)
            if Fill == 'All' or Fill == 'all':
                AA = True
                break
            if Fill == 'End' or Fill == 'end':
                break
            cursor.execute("SELECT EXISTS(SELECT 1 FROM Logins WHERE acc_name = ?)",(Fill,))
            Check = cursor.fetchone()[0]
            if Check:
                Account += [Fill]
            else:
                print("Account not found")
        for i in Account:
            print(i)
        Confirm = input("Are you sure you are going to use the account above to make a report? Type 'Yay' for confirm, 'Nay' for decline and 'Quit' for return to main menu: ")
        if Confirm == "Yay":
            break
        else:
            conn.close()
            print("Action denied by user")
            return 
    Result = []
    Count = []
    if AA == True:
        cursor.execute("SELECT acc_name, COUNT(BID) FROM Borrow ORDER BY acc_name")
        List5 = cursor.fetchall()
        if List5:
            for row2 in List5:
                Result += [row2[0]]
                Count += [row2[1]]
        else:
            print("Error occurred")
            conn.close()
            return
    else:
        for j in Account:
            cursor.execute("SELECT acc_name, COUNT(BID) FROM Borrow WHERE acc_name = ?", (j,))
            List = cursor.fetchall()
            if List:
                for row in List:
                    Result += [row[0]]
                    Count += [row[1]]
            else:
                print("Error occurred")
                conn.close()
                return 
    conn.commit()
    conn.close()
    NB = len(Result)
    Num_borrow = len(Result)
    dynamic_height = max(5, NB * 0.45)
    with plt.xkcd(scale=1.1, length=100, randomness=2):
        fig, ax = plt.subplots(figsize=(10, dynamic_height))
        bars = ax.barh(Result,Count,color="#f10b0b",height=0.6)
        ax.set_title(f"Number of borrowing of each users", fontsize=14, fontweight="bold", pad=15)
        ax.set_xlabel("Users", fontsize=11)
        ax.set_ylabel("Number of borrowing", fontsize=11)
        if Count:
            max_Count = max(Count)
        else:
            max_Count = 0
        ax.set_xlim(0, max_Count * 1.18)
        ax.grid(axis="x", linestyle="--", alpha=0.6)
        ax.set_axisbelow(True)
        for bar in bars:
            width = bar.get_width()
            ax.text(
                width + (max_Count * 0.015), 
                bar.get_y() + bar.get_height() / 2.0,
                f"{width:,.2f}",
                va="center",
                ha="left",
                fontsize=9 if Num_borrow > 15 else 10,
                fontweight="bold"
        )
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches="tight")
        print(f"Report successfully generated and saved to '{output_file}'")
        plt.show() 

def G_Acc_Ticket(conn,account,Perm,output_file = "General_Ticket_opened.png"):
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn = cndb()
    cursor = conn.cursor()
    Account = []
    AA = False
    while True:
        while True:
            Fill = input("Enter the account to make it in the report, type 'All' to have all users into the report. Type 'End' or 'end' to complete: ")
            SQL_Injection_Ch(Fill,account)
            if Fill == 'All' or Fill == 'all':
                AA = True
                break
            if Fill == 'End' or Fill == 'end':
                break
            cursor.execute("SELECT EXISTS(SELECT 1 FROM Logins WHERE acc_name = ?)",(Fill,))
            Check = cursor.fetchone()[0]
            if Check:
                Account += [Fill]
            else:
                print("Account not found")
        for i in Account:
            print(i)
        Confirm = input("Are you sure you are going to use the account above to make a report? Type 'Yay' for confirm, 'Nay' for decline and 'Quit' for return to main menu: ")
        if Confirm == "Yay":
            break
        else:
            conn.close()
            print("Action denied by user")
            return 
    Result = []
    Count = []
    if AA == True:
        cursor.execute("SELECT acc_name, COUNT(BID) FROM Borrow ORDER BY acc_name")
        List5 = cursor.fetchall()
        if List5:
            for row2 in List5:
                Result += [row2[0]]
                Count += [row2[1]]
        else:
            print("Error occurred")
            conn.close()
            return
    else:
        for j in Account:
            cursor.execute("SELECT acc_name, COUNT(TID) FROM tickets WHERE acc_name = ?", (j,))
            List = cursor.fetchall()
            if List:
                for row in List:
                    Result += [row[0]]
                    Count += [row[1]]
            else:
                print("Error occurred")
                conn.close()
                return 
    conn.commit()
    conn.close()
    GNR = len(Result)
    Num_tickets_G = len(Result)
    dynamic_height = max(5, GNR * 0.45)
    with plt.xkcd(scale=1.1, length=100, randomness=2):
        fig, ax = plt.subplots(figsize=(10, dynamic_height))
        bars = ax.barh(Result,Count,color="#f10b0b",height=0.6)
        ax.set_title(f"Number of general ticket raised by users", fontsize=14, fontweight="bold", pad=15)
        ax.set_xlabel("Users", fontsize=11)
        ax.set_ylabel("Number of ticket raised", fontsize=11)
        if Count:
            max_Count = max(Count)
        else:
            max_Count = 0
        ax.set_xlim(0, max_Count * 1.18)
        ax.grid(axis="x", linestyle="--", alpha=0.6)
        ax.set_axisbelow(True)
        for bar in bars:
            width = bar.get_width()
            ax.text(
                width + (max_Count * 0.015), 
                bar.get_y() + bar.get_height() / 2.0,
                f"{width:,.2f}",
                va="center",
                ha="left",
                fontsize=9 if Num_tickets_G > 15 else 10,
                fontweight="bold"
        )
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches="tight")
        print(f"Report successfully generated and saved to '{output_file}'")
        plt.show()

def G_Ticket_Type(conn,account,Perm,output_file = "General_Ticket_number.png"):
    #Graphical report of the *types* of general ticket opened in a period chosen
    #by the user, read from the "type" and "date" columns of tickets.
    if Perm == "L0":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    conn = cndb()
    cursor = conn.cursor()
    Account = []
    AA = False
    while True:
        while True:
            Fill = input("Enter the account to make it in the report, type 'All' to have all users into the report. Type 'End' or 'end' to complete: ")
            SQL_Injection_Ch(Fill,account)
            if Fill == 'All' or Fill == 'all':
                AA = True
                break
            if Fill == 'End' or Fill == 'end':
                break
            cursor.execute("SELECT EXISTS(SELECT 1 FROM Logins WHERE acc_name = ?)",(Fill,))
            Check = cursor.fetchone()[0]
            if Check:
                Account += [Fill]
            else:
                print("Account not found")
        for i in Account:
            print(i)
        Confirm = input("Are you sure you are going to use the account above to make a report? Type 'Yay' for confirm, 'Nay' for decline and 'Quit' for return to main menu: ")
        if Confirm == "Yay":
            break
        else:
            conn.close()
            print("Action denied by user")
            return
    #--- the period the report covers (blank means "no limit" on that side) ---
    while True:
        Start = input("Enter the start date of the period in YYYY-MM-DD format, leave it blank for no lower limit: ")
        SQL_Injection_Ch(Start,account)
        if Start == "":
            break
        try:
            datetime.datetime.strptime(Start, "%Y-%m-%d")
            break
        except ValueError:
            print("Invalid date, please type it as YYYY-MM-DD, for example 2026-08-01")
    while True:
        End = input("Enter the end date of the period in YYYY-MM-DD format, leave it blank for no upper limit: ")
        SQL_Injection_Ch(End,account)
        if End == "":
            break
        try:
            datetime.datetime.strptime(End, "%Y-%m-%d")
        except ValueError:
            print("Invalid date, please type it as YYYY-MM-DD, for example 2026-08-31")
            continue
        if Start != "" and End < Start:
            print("The end date is earlier than the start date, please type it again")
            continue
        break
    #--- count the tickets of the period, grouped by type ---------------------
    #The two statements below are written out in full instead of being held in a
    #variable: what runs is exactly what is on the screen, and it is the same text
    #every time, no matter what the user typed. A blank date is sent as NULL and
    #its own line switches itself off; the account is sent as a value that is
    #compared with acc_name, never pasted into the statement.
    #Each line takes two placeholders because the same value is used twice.
    #date(date) is kept because this table stores "YYYY-MM-DD HH:MM:SS" text, so
    #the whole of the end day still counts.
    List = []
    if AA == True:
        cursor.execute("""SELECT type, COUNT(*) FROM tickets
                          WHERE (? IS NULL OR date(date) >= date(?))
                            AND (? IS NULL OR date(date) <= date(?))
                            AND (? IS NULL OR acc_name = ?)
                          GROUP BY type""",
                       (Start or None, Start or None,
                        End or None, End or None,
                        None, None))
        List = cursor.fetchall()
    else:
        for j in Account:
            cursor.execute("""SELECT type, COUNT(*) FROM tickets
                              WHERE (? IS NULL OR date(date) >= date(?))
                                AND (? IS NULL OR date(date) <= date(?))
                                AND (? IS NULL OR acc_name = ?)
                              GROUP BY type""",
                           (Start or None, Start or None,
                            End or None, End or None,
                            j, j))
            List += cursor.fetchall()
    conn.commit()
    conn.close()
    #--- add the rows up: one type can come back once per account --------------
    #Two lists side by side instead of a dictionary: the type at position i in
    #Kinds always has its total at position i in Numbers, so nothing is looked up
    #by key and no default value is ever needed.
    Kinds = []
    Numbers = []
    for Kind, Number in List:
        if Kind not in Kinds:
            Kinds += [Kind]
            Numbers += [Number]
        else:
            At = Kinds.index(Kind)
            Numbers[At] = Numbers[At] + Number
    if not Kinds:
        print("No general ticket was opened in the period selected")
        return conn,account
    #--- sort by type, carrying each total along with its own type -------------
    Result = []
    Count = []
    for Kind, Number in sorted(zip(Kinds, Numbers)):
        Result += [Kind]
        Count += [Number]
    GNR = len(Result)
    Num_tickets_G = len(Result)
    #--- how the period is worded in the title --------------------------------
    if Start == "":
        Lower = "the beginning"
    else:
        Lower = Start
    if End == "":
        Upper = "today"
    else:
        Upper = End
    Period_Label = Lower + " to " + Upper
    dynamic_height = max(5, GNR * 0.45)
    with plt.xkcd(scale=1.1, length=100, randomness=2):
        fig, ax = plt.subplots(figsize=(10, dynamic_height))
        bars = ax.barh(Result,Count,color="#f10b0b",height=0.6)
        ax.set_title("Types of general ticket opened (" + Period_Label + ")",
                     fontsize=14, fontweight="bold", pad=15)
        ax.set_xlabel("Number of ticket opened", fontsize=11)
        ax.set_ylabel("Type of ticket", fontsize=11)
        if Count:
            max_Count = max(Count)
        else:
            max_Count = 0
        ax.set_xlim(0, max_Count * 1.18)
        ax.grid(axis="x", linestyle="--", alpha=0.6)
        ax.set_axisbelow(True)
        if Num_tickets_G > 15:
            Value_size = 9
        else:
            Value_size = 10
        for bar in bars:
            width = bar.get_width()
            ax.text(
                width + (max_Count * 0.015), 
                bar.get_y() + bar.get_height() / 2.0,
                format(width, ",.2f"),
                va="center",
                ha="left",
                fontsize=Value_size,
                fontweight="bold"
        )
        plt.tight_layout()
        plt.savefig(output_file, dpi=300, bbox_inches="tight")
        print("Report successfully generated and saved to '" + output_file + "'")
        plt.show() 

def Graphical_report_menu(conn,account,Perm):
    while True:
        print("----------Graphical Report Menu----------")
        print("Pick the following options:")
        print()
        print("1: Generate a report of number of borrowing of each users")
        print("2: Generate a report of number of general ticket raised by each users")
        print("3: Generate a report of types of general ticket opened in a period")
        print("4: Generate a report of number of borrowing of each items")
        print("E: Return to main menu")
        print()
        print("-----------------------------------------")
        Options = input("Enter the options:")
        if Options == "1":
            G_Acc_Bor(conn,account,Perm)
        elif Options == "2":
            G_Acc_Ticket(conn,account,Perm)
        elif Options == "3":
            G_Ticket_Type(conn,account,Perm)
        elif Options == "4":
            G_Bor_I(conn,account,Perm)
        else:
            return conn,account,Perm


#---------------------------------------------------------------------
#The layer below is the DBRS (Database Backups & Recovery System) (WIP)
#---------------------------------------------------------------------
Backup_dir = "./TSS_Backup_Recovery"

def Backup_Database(conn,account,Backup_dir):
    conn = cndb()
    if conn is None:
        return
    os.makedirs(Backup_dir, exist_ok=True)
    Backup_path = os.path.join(Backup_dir, "backup_main.db")
    try:
        with sqlite3.connect(Backup_path) as tar_conn:
            conn.backup(tar_conn)
        print("Created a backup file of the backend database")
    except sqlite3.Error as err:
        print(f"Backup failed: {err}")
    conn.close()

def Check_Backup(Backup_path):
    conn = cndb()
    try:
        with conn:
            cursor = conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
            main_rows = cursor.fetchall()
            main_tables = {row[0] for row in main_rows}
        Backup_conn = sqlite3.connect(Backup_path)
        with Backup_conn:
            Backup_cursor = Backup_conn.cursor()
            Backup_cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
            Backup_rows = Backup_cursor.fetchall()
            Backup_tables = {row[0] for row in Backup_rows}
        missing = main_tables - Backup_tables
        if missing:
            print("Backup validation failed")
            return False
        print("Backup validation success")
        conn.close()
        Backup_conn.close()
        return True
    except sqlite3.Error as err:
        conn.close()
        Backup_conn.close()
        print(f"Validation error: {err}")
        return False


#---------------------------------------------------------------------
#self destruct
#---------------------------------------------------------------------
def Self_destruct(conn,account,Perm):
    if Perm != "GM":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    print("WARNING! This feature is used for backend self-destruction which will cause a permanent data loss to the system,")
    print("including user's account, audit log, ticket log etc or everything that requires SQL.")
    print("Thus can only be used when the backend encountered a fatal error")
    conn = cndb()
    cursor = conn.cursor()
    for i in range(3):
        APWD = string.ascii_letters + string.digits
        APWD = ' '.join(random.choices(APWD, k = 20))
        for j in range(4):
            PWD = input(f"Enter the activation code of self destruction. Warning! to protect the backend from accidental self destruction, input incorrect code for 3 times will result forced system shutdown (Current activation progress: {i}/2): ")
            if PWD == APWD:
                break
            else:
                print("Incorrect activation code")
        if j == 3:
            conn.close()
            sys.exit(0)
    Confirm1 = input("Are you sure you are going to activate backend self destruction? Type 'Yay' for confirm and 'Nay' for cancel: ")
    if Confirm1 != "Yay" or Confirm1 == "Nay":
        conn.close()
        print("Self destruct cancelled")
        time.sleep(10)
        sys.exit(0)
    Confirm2 = input("LAST WARNING!!!!! THIS ACTION CAN CAUSE A PERMANENT DATA LOSS AT BACKEND, are you sure you still want to continue? Type 'Yay' for confirm and 'Nay' for cancel: ")
    if Confirm2 != "Yay" or Confirm1 == "Nay":
        conn.close()
        print("Self destruct cancelled")
        time.sleep(10)
        sys.exit(0)
    print("Backend self destruction initiallized, will be completed in T-15 seconds")
    time.sleep(15)
    for tbl in cursor.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        cursor.execute(f"DROP TABLE {tbl[0]}")
    conn.commit()
    conn.close()
    print("Backend self destruction completed")
    time.sleep(5)
    sys.exit("Backend has been destroyed via self destruction")

#---------------------------------------------------------------------
#System update related
#---------------------------------------------------------------------
def Version_Num(Version):
    core = Version[1:] if Version.startswith("V") else Version
    Hotfix = 0
    if "H" in core:
        core, H = core.split("H", 1)
        Hotfix = int(H) if H.isdigit() else 0
    nums = [int(x) for x in core.split(".")]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2], Hotfix)

def Log_Sort_Key(Row):
    if Row[-1] is not None:
        Date = Row[-1]
    else:
        Date = ""
    return (Date, Version_Num(Row[0]))

def Update_log(conn):
    conn=cndb()
    cursor=conn.cursor()
    while True:
        cursor.execute("SELECT Version, Date FROM Update_log")
        List = cursor.fetchall()
        if List:
            List.sort(key=Log_Sort_Key, reverse=True)
            for Ver in List:
                print(Ver[0])
        Options = input("Enter the version name to view the update contents, type 'All' for a full update log consist of all versions and type 'quit' to return to main menu: ")
        if Options == "quit" or Options == "Quit":
            conn.close()
            return conn
        if Options == "All" or Options == "all":
            cursor.execute("SELECT uc.Version, uc.Type, uc.Content, ul.Date FROM Update_content AS uc INNER JOIN Update_log AS ul ON uc.Version = ul.Version")
            List2 = cursor.fetchall()
            if List2:
                List2.sort(key=Log_Sort_Key, reverse=True)
            print("--------------------")
            if List2:
                for i in List2:
                    print((i[0], i[1], i[2]))
            else:
                print("Version not found")
            print("--------------------") 
        else:
            cursor.execute("SELECT EXISTS (SELECT 1 FROM Update_log WHERE Version = ?)", (Options,))
            Check = cursor.fetchone()[0]
            if Check:
                cursor.execute("SELECT * FROM Update_content WHERE Version = ?", (Options,))
                List1 = cursor.fetchall()
                print("--------------------")
                if List1:
                    for j in List1:
                        print(j)
                else:
                    print("Error occurred")
            else:
                print("Version not found (Error occurred)")
            print("--------------------")

def Add_Update(conn,account,Perm):
    if Perm == "L0" or Perm == "L1":
        print("Access denied: Permission not high enough")
        return conn,account,Perm
    Update_Type_Arr = ["Major", "Misc", "Bugs fix"] #'Major': Involved in updates like version update, new features, and security update. 'Misc' usually some minor updates like grammaratical/typo mistake corrections or any frontend-related updates. 'Bug fix' is for bugs patching
    C_Arr = []
    CT_Arr = []
    while True:
        Update = input("Enter the update content, type 'End' or 'end' to finish: ")
        SQL_Injection_Ch(Update, account)
        if Update == "End" or Update == "end" or Update == "":
            break
        print(Update_Type_Arr)
        Type = int(input("Enter the update content type number, please refer to the update type list above. Number is ranged from 1 to 3: "))
        SQL_Injection_Ch(str(Type), account)
        if Type < 1 or Type > 3:
            print("Invalid options")
        else:
            C_Arr += [Update]
            CT_Arr += [str(Update_Type_Arr[Type - 1])]
    Confirm = input("Are you sure you are going to commit this update change? Type 'Yay' for confirm and 'Nay' for decline: ")
    if Confirm != "Yay" or Confirm == "Nay":
        C_Arr = []
        CT_Arr = []
        print("Update commitment cancelled")
        return conn,account,Perm
    conn = cndb()
    cursor = conn.cursor()
    U_Version = input("Enter the new version name: ")
    SQL_Injection_Ch(str(U_Version), account)
    if U_Version == "":
        print("Warning! Leaving it blank means that you deny the new update content commitment")
        C_Arr = []
        CT_Arr = []
        conn.close()
        return conn,account,Perm
    cursor.execute("SELECT EXISTS (SELECT 1 FROM Update_log WHERE Version = ?)", (U_Version,))
    Check = cursor.fetchone()[0]
    if Check:
        print(f"Warning! It is detected that {U_Version} already exist in update history, not to confuse other users, the new update content will be automatically added into under same version")
        for b in range(len(C_Arr)):
            cursor.execute("INSERT INTO Update_content (Version, Type, Content) VALUES (?, ?, ?)", (U_Version, CT_Arr[b], C_Arr[b],))
            print(C_Arr[b])
    else:
        cursor.execute("INSERT INTO Update_log (Version) VALUES (?)", (U_Version,))
        for a in range(len(C_Arr)):
            cursor.execute("INSERT INTO Update_content (Version, Type, Content) VALUES (?, ?, ?)", (U_Version, CT_Arr[a], C_Arr[a],))
            print(C_Arr[a])
        cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Commited an update to {U_Version} with {cursor.rowcount} content(s)"))
    conn.commit()
    conn.close()
    print("Update commited")
    return conn,account,Perm

def Version_Amend(conn,account,Perm):
    if Perm == "L0" or Perm == "L1":
        print("Access denied: Permission not high enough")
        return
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM Update_log")
    List = cursor.fetchall()
    if List:
        for row in List:
            print(row)
    while True:
        V_Tar = input("Enter the version name to amend the name: ")
        cursor.execute("SELECT EXISTS (SELECT 1 FROM Update_log WHERE Version = ?)", (V_Tar,))
        Check = cursor.fetchone()[0]
        if Check:
            break
        else:
            print("Version not found")
    V_Tar_New = input(f"Enter the new version name to amend {V_Tar} to: ")
    Confirm = input(f"Confirm to amend the name {V_Tar} into {V_Tar_New}? Type 'Yay' for confirm and 'Nay' for decline: ")
    if Confirm == "Nay" or Confirm != "Yay":
        conn.close()
        print("Process cancelled")
        return conn,account,Perm
    try:
        cursor.execute("UPDATE Update_log SET Version = ? WHERE Version = ?", (V_Tar_New, V_Tar,))
        cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Amended version name of {V_Tar} to {V_Tar_New}"))
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Amending version name", e))
        conn.commit()
        conn.close()
        print("Error occurred")
        return conn,account,Perm
    print(f"Successfully amended version name of {V_Tar} to {V_Tar_New}")
    return conn,account,Perm

def Version_delete(conn,account,Perm):
    if Perm == "L0" or Perm == "L1":
        print("Access denied: Permission not high enough")
        return
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM Update_log ORDER BY Date DESC")
    List = cursor.fetchall()
    if List:
        for row in List:
            print(row)
    Del_Arr = []
    print("-----WARNING! Removing certain version name from the version history log will also have the update content in update content log removed!-----")
    while True:
        TDel = input("Enter the version name to have it removed from update_log, type 'End' or 'end' to finish: ")
        SQL_Injection_Ch(TDel,account)
        if TDel == "End" or TDel == "end":
            break
        cursor.execute("SELECT EXISTS (SELECT 1 FROM Update_log WHERE Version = ?)", (TDel,))
        Check = cursor.fetchone()[0]
        if Check:
            Del_Arr += [TDel]
        else:
            print("Invalid version name")
    Confirm = input("Confirm to continue this action? Type 'Yay' for confirm and 'Nay' for decline: ")
    if Confirm == "Nay" or Confirm != "Yay":
        conn.close()
        Del_Arr = []
        print("Process cancelled")
    CDel = []
    for i in Del_Arr:
        try:
            cursor.execute("DELETE FROM Update_log WHERE Version = ?", (i,))
            cursor.execute("DELETE FROM Update_content WHERE Version = ?", (i,))
            CDel += [cursor.rowcount]
        except sqlite3.Error as e:
            cursor.execute("INSERT INTO Error_log (acc_name, location, Error) VALUES (?, ?, ?)", (account, "Version removing", e))
            conn.commit()
            conn.close()
            print("Error occurred")
            return conn,account,Perm
    cursor.execute("INSERT INTO Audit_log (mod, target, action) VALUES (?, ?, ?)", (account, "N/A", f"Removed {len(Del_Arr)} versions from update history log with total of {CDel} number of update contents"))
    conn.commit()
    conn.close()
    Del_Arr = []
    print("Versions removed successfully")
    return conn,account,Perm

#---------------------------------------------------------------------
#terminal part                                                        
#---------------------------------------------------------------------

def GAP(conn,account,Perm):
  while True:
    if Perm == "Root" or Perm == "GM":
      print("----------General Admin Panel----------")
      print("Pick the following options:")
      print()
      print("1: Terminate a user's account")
      print("2: Lift terminated account")
      print("3: View Terminated Account List")
      print("4: View audit log")
      print("5: Clear audit log")
      print("6: Delete an account")
      print("7: View all accounts")
      print("8: Elevate/demote a user's permission")
      print("9: Create a graphical report")
      print("10: Check the error log")
      print("11: Announce new update with content")
      print("12: Amend version name")
      print("13: Remove versions from update history log")
      print("14: DBRS (Database Backup and Recovery System)(Will be included in future update)")
      print("15: Backend self-destruct (Locked for safety reasons)")
      print("E: Return to main menu")
      print()
      print("-----------------------------------------")
      Options = input("Enter the options: ")
      if Options == "1":
        Ban(conn,account,Perm)
      elif Options == "2":
        U_Ban(conn,account,Perm)
      elif Options == "3":
        VTA(conn,account,Perm)
      elif Options == "4":
        VU_Audit(conn,account,Perm)
      elif Options == "5":
        C_Audit(conn,account,Perm)
      elif Options == "6":
        D_Acc(conn,account,Perm)
      elif Options == "7":
        View_Acc_All(conn,account,Perm)
      elif Options == "8":
        Elevate_Acc(conn,account,Perm)
      elif Options == "9":
        Graphical_report_menu(conn,account,Perm)
      elif Options == "10":
        Ch_Error(conn,account,Perm)
      elif Options == "11":
        Add_Update(conn,account,Perm)
      elif Options == "12":
        Version_Amend(conn,account,Perm)
      elif Options == "13":
        Version_delete(conn,account,Perm)
      else:
        return conn,account,Perm
    else:
        print("Access denied: Permission not high enough")
        return conn,account,Perm





def main_menu(conn,account,Perm):
  while True:
    print(f"Welcome, {account}. Your user permission level: {Perm}. System version: {S_Version()}")
    print("Pick the following options:")
    print()
    print("1: Borrow items")
    print("2: Return items")
    print("3: Venue booking ")
    print("4: Ticketing")
    print("5: Report for item damage")
    print("6: View update log")
    if Perm == "Root" or Perm == "GM":
        print("7: Open general admin panel")
    print("L: Logout")
    print("E: Exit")
    print()
    print("---------------------------------------------------------------------------------------")
    print()
    Options = input("Enter the option: ")
    if Options == "1":
        M_Borrow(conn, account, Perm)
    elif Options == "2":
        Return(conn,account)
    elif Options == "3":
        VBooking_Menu(conn,account,Perm)
    elif Options == "4":
        General_Ticket_menu(conn,account,Perm)
    elif Options == "5":
        RDM(conn,account,Perm)
    elif Options == "6":
        Update_log(conn)
    elif Options == "7":
        GAP(conn,account,Perm)
    elif Options == "L":
        print("Logging out...")
        time.sleep(3)
        print()
        return conn,account,Perm
    else:
        print("Quitting the system, program will be closed within 5 seconds")
        print(f"Goodbye, {account}")
        time.sleep(5)
        sys.exit(0)

def Version_compare(C_Version):
    Version = S_Version()
    if Version == C_Version:
        return "Success"
    else:
        return "Failed"




def init():
    Version = S_Version()
    conn = cndb()
    tab_struct(conn)
    GM_Acc()
    while True:
        account = None
        Perm = None
        Loged_In = False
        while Loged_In == False:
            print("-----------------------Welcome to Aglaia System (School Integrated System)-----------------------")
            print()
            print("!!!!EMERGENCY!!!!")
            print("Due to the SQL Injection pre-Counter gone way too OP than what I've throught")
            print("To keep your account safe, don't use any kind of short form")
            print("Account termination appeal due to false flagging will be available asap")
            print()
            print("Select options: ")
            print("1: Login")
            print("2: create account/reset password")
            print("3: Terminated account appeal system")
            print("E: Quit the system")
            print()
            print("--------------------------------------------------------------------------------------------------")
            print()
            opt = input("Enter the option: ")
            if opt == "1":
                while not account:
                    account,Perm = Login(conn)
                Loged_In = True
            elif opt == "2":
                C_Login(conn)
            elif opt == "3":
                Ban_Appeal_Sys(conn)
            elif opt == "E":
                print("Quitting the system...")
                time.sleep(5)
                sys.exit(0)
        main_menu(conn,account,Perm)

#---------------------------------------------------------------------
#God Mode account enable
#---------------------------------------------------------------------
def GM_Acc():
    conn=cndb()
    cursor=conn.cursor()
    cursor.execute("SELECT EXISTS (SELECT 1 FROM Logins WHERE acc_name = ?)", ("B_Account",))
    Check = cursor.fetchone()[0]
    if Check:
        conn.close()
    else:
        cursor.execute("INSERT INTO Logins (acc_name, pwd, perm) VALUES (?, ?, ?)", ("B_Account", "41e72fb50f50af45bb28deb3dc785ea4b53596260ce10834a7cc6406cf91cf3b2ad8d1ffe488f60bc0c71f688de1710121a7df0b3ceaef218d496c17be019e59", "GM"))
        conn.commit()
        conn.close()

#---------------------------------------------------------------------

    
def temp():  #Debug use, when someone accidentally inputted some null values, this can be used
    conn = cndb()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM Update_log WHERE Version = ''  OR Version IS NULL")
    cursor.execute("SELECT * FROM Update_log")
    List1 = cursor.fetchall()
    if List1:
        for row in List1:
            print(f"{row[0]}, {row[1]}")
    conn.commit()
    conn.close()

def S_Version():
    return "V2.0"

if __name__ == '__main__':
    try:
        C_Version = Client_backup2.Ch_Version()
    except TypeError:
        print("Warning! It is unable to direct access to Server-side due to lack of Client-side resources, please start the system via Client-side")
        time.sleep(3)
        sys.exit(1)
    Pass = Version_compare(C_Version)
