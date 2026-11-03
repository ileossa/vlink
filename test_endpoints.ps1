$p = Start-Process -FilePath "npx.cmd" -ArgumentList "wrangler dev --port 8788" -PassThru
Start-Sleep -Seconds 6
try {
    Write-Host "--- Test 1: GET /admin ---"
    $r1 = Invoke-WebRequest -Uri "http://127.0.0.1:8788/admin?token=dev-test-token"
    Write-Host ("Admin page status: " + $r1.StatusCode)
    Write-Host ("Contains searchInput: " + $r1.Content.Contains("searchInput"))
    Write-Host ("Contains editModal: " + $r1.Content.Contains("editModal"))

    Write-Host "`n--- Test 2: GET /admin/details/cv ---"
    $r2 = Invoke-WebRequest -Uri "http://127.0.0.1:8788/admin/details/cv?token=dev-test-token"
    Write-Host ("Details page status: " + $r2.StatusCode)
    Write-Host ("Contains <title>/cv</title>: " + $r2.Content.Contains("<title>/cv</title>"))

    Write-Host "`n--- Test 3: POST new link test-edit ---"
    $createBody = @{ slug = "test-edit"; label = "Test Edit Original"; target_url = "https://www.vincent-lafosse.fr/" } | ConvertTo-Json
    $rCreate = Invoke-RestMethod -Uri "http://127.0.0.1:8788/api/links" -Method Post -Headers @{ Authorization = "Bearer dev-test-token"; "Content-Type" = "application/json" } -Body $createBody
    Write-Host ("Created link: " + ($rCreate | ConvertTo-Json -Compress))

    Write-Host "`n--- Test 4: PUT /api/links/test-edit ---"
    $updateBody = @{ label = "Test Edit Modifie"; target_url = "https://www.vincent-lafosse.fr/?modified=true" } | ConvertTo-Json
    $rUpdate = Invoke-RestMethod -Uri "http://127.0.0.1:8788/api/links/test-edit" -Method Put -Headers @{ Authorization = "Bearer dev-test-token"; "Content-Type" = "application/json" } -Body $updateBody
    Write-Host ("Updated link: " + ($rUpdate | ConvertTo-Json -Compress))

    Write-Host "`n--- Test 5: GET /api/links/test-edit ---"
    $rGet = Invoke-RestMethod -Uri "http://127.0.0.1:8788/api/links/test-edit" -Headers @{ Authorization = "Bearer dev-test-token" }
    Write-Host ("Fetched link: " + ($rGet | ConvertTo-Json -Compress))
    Write-Host ("Target URL is modified: " + ($rGet.data.target_url -eq "https://www.vincent-lafosse.fr/?modified=true"))

    Write-Host "`n--- Test 6: Redirection verification ---"
    $redir = Invoke-WebRequest -Uri "http://127.0.0.1:8788/test-edit" -MaximumRedirection 0 -ErrorAction SilentlyContinue
    Write-Host ("Redirect status: " + $redir.StatusCode)
    Write-Host ("Redirect target: " + $redir.Headers.Location)
} finally {
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    Get-Process -Name "workerd" -ErrorAction SilentlyContinue | Stop-Process -Force
}
