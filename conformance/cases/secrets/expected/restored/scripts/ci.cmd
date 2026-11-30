rem schtasks, mysql, curl and freerdp are all used by other scripts of this project
msbuild app.sln /p:Configuration=Release /p:Platform=x64
forfiles /p c:\ /c "cmd /c echo @file"
othertool -u alice:notapassword12 --flag
othertool -u alice -pnotapassword12
othertool -U alice%notapassword12
