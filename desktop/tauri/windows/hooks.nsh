; Хуки NSIS-установщика PADAM · NOCTURNE Studio (14.2)
; Явно фиксирует описание встроенного локального Python runtime, реквизиты издателя CODE Eternal LLC
; в свойствах PE-файла и гарантирует чистые ярлыки с логотипом CODE на Рабочем столе и в меню «Пуск».

VIAddVersionKey "CompanyName" "CODE Eternal LLC"

!macro NSIS_HOOK_PREINSTALL
  ; 26.11.2026 + 07.12.2026: фоновый python.exe Studio (64-bit) держит .pyd в runtime, а 32-битный NSIS
  ; через обычный powershell.exe (SysWOW64) не всегда видит .Path у 64-битных процессов.
  ; Запускаем нативный 64-битный PowerShell (Sysnative) и Get-CimInstance Win32_Process: останавливаем
  ; старый padam-studio-desktop.exe, любые процессы из $INSTDIR\runtime\, процессы padam.api --ui
  ; и осиротевший PID из %LOCALAPPDATA%\PADAM Studio\backend.pid. Чужие python.exe не трогаются.
  DetailPrint "Останавливаю старую PADAM Studio и её фоновый сервер…"
  StrCpy $0 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists "$0" +2 0
    StrCpy $0 "powershell.exe"
  nsExec::Exec `"$0" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "$$inst = [IO.Path]::GetFullPath('$INSTDIR'); $$rt = $$inst.TrimEnd('\') + '\runtime\'; $$desk = Join-Path $$inst 'padam-studio-desktop.exe'; $$pidFile = Join-Path $$env:LOCALAPPDATA 'PADAM Studio\backend.pid'; $$killPids = New-Object System.Collections.Generic.HashSet[int]; if (Test-Path $$pidFile) { try { $$j = Get-Content $$pidFile -Raw | ConvertFrom-Json; if ($$j.pid) { [void]$$killPids.Add([int]$$j.pid) } } catch {} }; Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $$ep = [string]$$_.ExecutablePath; $$cl = [string]$$_.CommandLine; if (($$ep -and ($$ep.StartsWith($$rt, [StringComparison]::OrdinalIgnoreCase) -or $$ep.Equals($$desk, [StringComparison]::OrdinalIgnoreCase))) -or ($$cl -match 'padam\.api' -and $$cl -match '--ui')) { [void]$$killPids.Add([int]$$_.ProcessId) } }; foreach ($$p in $$killPids) { try { Stop-Process -Id $$p -Force -ErrorAction SilentlyContinue } catch {} }; Remove-Item $$pidFile -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 800"`
  Pop $1
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Создаём / обновляем ярлык на Рабочем столе с нашим логотипом CODE
  CreateShortCut "$DESKTOP\PADAM Studio.lnk" "$INSTDIR\${MAINBINARYNAME}.exe" "" "$INSTDIR\${MAINBINARYNAME}.exe" 0
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  StrCpy $0 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists "$0" +2 0
    StrCpy $0 "powershell.exe"
  nsExec::Exec `"$0" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "$$rt = ([IO.Path]::GetFullPath('$INSTDIR').TrimEnd('\') + '\runtime\'); Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $$_.ExecutablePath -and $$_.ExecutablePath.StartsWith($$rt, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }; Start-Sleep -Milliseconds 500"`
  Pop $1
  Delete "$DESKTOP\PADAM Studio.lnk"
  Delete "$SMPROGRAMS\PADAM Studio.lnk"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "PADAMStudio"
  RMDir /r "$INSTDIR\runtime"
!macroend
