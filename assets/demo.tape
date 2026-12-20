# Сценарий VHS (https://github.com/charmbracelet/vhs) для записи демо холодного старта PADAM Phoenix
Output assets/cold_start_demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1200
Set Height 680
Set Padding 20
Set Theme "Catppuccin Mocha"

Type "python -X utf8 scripts/cold_start_demo.py"
Enter
Sleep 4s

Type "python -X utf8 scripts/cold_start_demo.py --json"
Enter
Sleep 4s
