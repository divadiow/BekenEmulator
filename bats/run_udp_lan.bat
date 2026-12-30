@echo off
setlocal
rem Two stations send periodic NTP requests to each other. Inspect scratch\udp-*\ip.pcap.
set "ROOT=%~dp0.."
set "IMAGE=%ROOT%\firmwares\OpenBK7231T_QIO_1.18.300_obkConfig_staOpen_BekenSim_netTraffic.bin"
set "OPTIONS=-key TUYA --only-uart --wifi-peer ap --wifi-ssid BekenSim --pcap-ip ip.pcap"
if not exist "%ROOT%\bekensim.exe" (echo Build bekensim.exe first & exit /b 1)
for %%i in (1 2) do if not exist "%ROOT%\scratch\udp-%%i" mkdir "%ROOT%\scratch\udp-%%i"
start "UDP 192.168.1.100" /D "%ROOT%\scratch\udp-1" "%ROOT%\bekensim.exe" "%IMAGE%" %OPTIONS% --udp-lan 24000:2:1 --net-http-get "/cm?cmnd=ntp_setServer%%20192.168.1.101"
start "UDP 192.168.1.101" /D "%ROOT%\scratch\udp-2" "%ROOT%\bekensim.exe" "%IMAGE%" %OPTIONS% --udp-lan 24000:2:2 --net-http-get "/cm?cmnd=ntp_setServer%%20192.168.1.100"
