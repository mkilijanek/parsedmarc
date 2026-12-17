# Exchange Online przez Microsoft Graph

parsedmarc pobiera i odnawia tokeny aplikacji Entra ID. IMAP może pozostać wyłączony.

## Przygotowanie

1. Zarejestruj aplikację w Entra ID. Do odczytu i przenoszenia raportów przydziel rolę `Application Mail.ReadWrite` ograniczoną do skrzynki raportowej przez [Exchange Online Application RBAC](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac). Uprawnienia się sumują. Sprawdź, czy aplikacja nie ma też dostępu do wszystkich skrzynek przez Entra ID.
2. Skopiuj `.env.example` do `.env`. Ustaw `TENANT_ID`, `CLIENT_ID` i `MAILBOX` (UPN lub identyfikator obiektu skrzynki).
3. Utwórz katalog `secrets` i zapisz **wartość** sekretu aplikacji w `secrets/msgraph_client_secret.txt`. Ogranicz dostęp do pliku, zapewniając odczyt użytkownikowi kontenera (UID 1000 w standardowym obrazie). Compose montuje plik pod `/run/secrets/msgraph_client_secret`.
4. Skopiuj `ini/parsedmarc.ini.example` do `ini/parsedmarc.ini`. Skonfiguruj miejsce zapisu wyników. Domyślne `test = true` pozostawia wiadomości w skrzynce, więc raporty mogą zostać przetworzone ponownie.

## Uruchomienie i weryfikacja

```sh
docker compose config -q
docker compose up -d --build
docker compose logs -f parsedmarc
```

Domyślnie Compose buduje lokalny obraz z `Dockerfile`. Aby użyć gotowego obrazu, ustaw `PARSEDMARC_IMAGE` na dostępny tag lub digest z obsługą Graph i zmiennych `_FILE`, a następnie wykonaj `docker compose pull parsedmarc` i `docker compose up -d --no-build`.

Sprawdź, czy raport testowy z folderu Inbox trafił do miejsca zapisu. Sama inicjalizacja klienta Graph nie potwierdza dostępu do skrzynki. Ustaw `test = false`, wykonaj `docker compose restart parsedmarc` i sprawdź przeniesienie wiadomości do archiwum. Przy dużej skrzynce zobacz [OPERATIONS.md](OPERATIONS.md).

Po lokalnym zbudowaniu obrazu uruchom `sh scripts/test-graph-compose.sh`. Test używa fikcyjnego sekretu i sprawdza konfigurację bez połączenia z Microsoft Graph.

## Migracja

Usuń `REFRESH_SECONDS` z `.env` oraz stare wpisy `token_file` i `client_secret` z sekcji `[msgraph]`. Zachowaj własne ustawienia wyjść i folderów. Po zmianie zatrzymaj i usuń poprzedni kontener `msgraph-token-refresh`, jeśli nadal działa. Współdzielony wolumen tokenów nie jest już używany.
