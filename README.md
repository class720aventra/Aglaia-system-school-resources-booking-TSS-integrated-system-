# Modules imported and instructions 

## Modules used:
Main script: 
* sqlite3 (prior to V2) 
* psycopg (PostgreSQL 3) (after V3)
* getpass
* datetime
* time
* hashlib
* random
* string
* sys
* os
* shutil
* re
* json
* subprocess
* matplotlib (pyplot)

Client-side:
* sqlite3
* time
* sys
* os
* platform

-----------------------------------------------------------------------------------------------------------------------------------------------------------

## Features not yet finished/implanted:
* Full Dianostic function
* Export CSV/Graphical report

-----------------------------------------------------------------------------------------------------------------------------------------------------------

## Instructions:
* The entire prototype project is being packaged as a folder which comes with SBA.py (Main part of the project), Client.py (Client-side of the project) and 2 markdown files, including this file you've opened, and the another .md file is about issues found with the project.
* It is strongly advised to boot the project via Client.py instead of SBA.py directly, although you can directly boot the project in SBA.py
* Any missing python file in the project folder can result in immediate crash
* Never try to SQL injection, your account will ended up badly

-----------------------------------------------------------------------------------------------------------------------------------------------------------

## For users using VSCode:
* Make sure to enable 'Execute in file directory' or it will result in connection error from SQLite3!!!!!!!!!!!!!
* You can also drag the folder to identical directory where you have installed VSCode
* (IMPORTANT) Somehow VSCode doesn't have matplotlib installed, soon another script will be included which can install matplotlib automatically if not included

-----------------------------------------------------------------------------------------------------------------------------------------------------------

## For users using Google Colab (MUST READ):
Please strictly follow the following instructions before running the system in Google Colab, or it will return an Import Module Error:
1. Dump the file to Google Drive, suggested to dump it to 'My Drive'
2. Prepare 4 cells
3. Paste Client.py to 3rd cell and SBA.py to 4th cell
4. Click the folder icon at the left of Google Colab, click it
5. Click 'Mount Drive', the icon should be a folder with Google Drive icon
6. Paste the following 2 commands into top 2 cells in the Colab notebook which you have created for the system:
   * !cp drive/MyDrive/SBA_TSS/SBA.py .
   * !cp drive/MyDrive/SBA_TSS/Client.py .
7. Run these 2 commands first before running the system
8. You can run the system via Client.py cell

-> The reason why you must mount Google Drive and run the 2 commands above before running the system because Google Colab doesn't support calling another python file while VSCode does, so the developement environment of this system is entirely in VSCode. How Client.py and SBA.py is called in the system is via custom module importing, however this kind of python file calling is NOT supported in Colab and not running those command will return an error because Colab uses built-in module library and the 'custom module' are not in the library. 

-----------------------------------------------------------------------------------------------------------------------------------------------------------

## Future update roadpath:
1. SQLite as backend will be ditched, instead PostgreSQL will be used, however SQLite may still be kept during transitional period *
2. After switched to PostgreSQL, hopefully more features will be added

   * The reason why SQLite will be replaced by PostgreSQL because to really support multi-user instead of single user and also SQLite is for local and small sized system but we won't just aim for it

-----------------------------------------------------------------------------------------------------------------------------------------------------------

# Highlights for Aglaia V3.0

## New features:
1. GUI+CLI dual support (This feature is ment to achieve one of major target of Aglaia V3 while still able to support IDE like Google Colab but can't guarantee that Aglaia System after V3 can still support Colab)
2. PostgreSQL instead of SQLite for server-side
3. E-Library (could be a V2 update, depends)
4. Coloured words instead of all white
5. Chinese/English dual language support
6. User setting and profile
7. Support Discord (as a bot) (this should be a long term aim so don't expect it appear in earlier V3)

## Experience optimizations:
1. Completing the existing feature from V2
2. better logic flow (more realistic experience)
3. code optimization (hopefully)

## Security:
1. seed account not longer be inserted via server-side script but rather directly in database server (long term aim, it will become only able to access via a 'portal')

-----------------------------------------------------------------------------------------------------------------------------------------------------------

# Aglaia System V3 FAQ

* Q: Will the data from SQLite3 database being migrated to V3?
* A: Most likely yes, although it is challenging and require some time, but this is what I want

* Q: Why Google Colab no longer being supported in V3?
* A: First of all, the data stored in Google Colab are lost if you restart session, which is the dumpest. Also more number of lines a python code has, the laggier Google Colab is. Also unlike some independent IDE, Google Colab needs to do some extra unnecessary steps before it really runs the code. And the most importantly some modules are not available to be used in Colab

* Q: Will I able to get the source code of Aglaia System?
* A: Yes, as it will be uploaded to Github, last V2 version of Aglaia will also being uploaded to Github but as an achieve and the folder will remain untouched. Aglaia System is positioned as open source software so everyone can obtain the source code, but for GPL license, I will not apply one for Aglaia for anytime soon

* Q: Will there be any website for Aglaia System?
* A: Hopefully yes but likely to use the template instead of building one all over from sctratch by HTML as I am lazy to do it

* Q: How can I receive the notification of Aglaia System update?
* A: As due to the limitation of my coding skills, I am unable to build a script that can automatically fetch latest version from Github, so maybe I will open a Discord server 

* Q: Can I modify the code of Aglaia System?
* A: Please refer to FAQ above, it gives the answer that you want

* Q: Will there be an .exe format of Aglaia System?
* A: No and never will be released for maximum flexibility

-----------------------------------------------------------------------------------------------------------------------------------------------------------

* Q: How to setup a Aglaia Database server?
* A: Just like how to setup a PostgreSQL server, but I might release an instruction for that

* Q: How do I report a bug/vulnerability or whatever?
* A: In Discord, otherwise Github, but don't email me

* Q: Can I manually rewrite the V2 code and make it into V3?
* A: Yeah, you can. Actually I don't stop these kind of nincompoopal act although there's a much better, convenient and time saving method. Just don't complain to me for this because you didn't pick any ways but the weirdest one

* Q: Can I add hex bytes array writing in Aglaia system?
* A: Refer to the FAQ above related to code editing. But I would sincerely warn you that hex bytes array writing is commonly used for logically destroying the machine and if someone's machine is destroyed because of this, I ain't gonna be responsible for your hex bytes array writing as I didn't add it but you

-----------------------------------------------------------------------------------------------------------------------------------------------------------

* Q: Since this is open source, if I have my account banned in an Aglaia System distribution, can I just view the source code, connect to the database server and perform SQL operations?
* A: No, as the source code released into Github has the PostgreSQL database connection information left blank, meaning you are unable to check any specific database server's information. Don't even expect me to help you so if you are really get banned from an Aglaia System, just file a ban appeal there instead of thinking about nasty ways to solve it

* Q: Will there be other level of account terminations implanted in the future? (e.g. IP address ban, hardware ban etc)?
* A: No and NEVER will be implanted, initially we are not going to build another Double Counter for this IP address flag, I am also not very that bothered for implanting hardware flag (Off topic: Btw screw Double Counter in any mean)
