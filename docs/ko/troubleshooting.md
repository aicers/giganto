# 문제 해결

## 프로세스가 시작되지 않을 때

- 명시적으로 설정한 `data_dir`가 실제로 존재하는지 확인합니다. 생략한 경우,
  프로세스가 작업 디렉터리에 `data`를 생성할 수 있는지 확인합니다.
- 인증서, 개인 키, CA 인증서 경로가 올바른지 확인합니다.
- Giganto 인증서가 `<instance>.<service>.<host>.<domain>` 형식의 SAN DNS 이름을
  가지고 있는지 확인합니다. `<service>@<host>` 형식의 CN만 있는 인증서는 시작 시
  거부됩니다.
- Giganto가 종료하기 전에 남긴 오류를 확인합니다. 셸에서 실행했다면 표준 오류에,
  systemd에서 실행했다면 해당 유닛 저널에 `err` 우선순위로
  기록됩니다(`journalctl -u <unit> -p err`).

## GraphQL 접속이 되지 않을 때

- 클라이언트 인증서를 함께 제시하고 있는지 확인합니다.
- 서버 실행 시 전달한 `--ca-certs`가 클라이언트 인증서 검증에 사용되므로, 인증서 체인이 일치하는지 확인합니다.
- 로그에서 `TLS handshake from <address> failed: <error>`를 확인합니다. 이 기록은
  WARN 수준이므로 systemd에서는 `-p err`가 아니라
  `journalctl -u <unit> -p warning`으로 확인합니다. 여기에 `NoKxGroupsInCommon`이
  있으면 클라이언트가 X25519MLKEM768을 제시하지 않는 것이므로 클라이언트를
  업그레이드해야 합니다.

## 클러스터가 정상 연결되지 않을 때

- `peer_srv_addr`와 `peers` 값이 실제 네트워크와 일치하는지 확인합니다.
- peers 간 방화벽 정책과 라우팅을 점검합니다.
- 노드별 인증서 및 이름 정책이 상호 검증 요구 사항과 맞는지 확인합니다. 각
  `peers[].hostname`은 피어 인증서의 SAN DNS 이름이어야 합니다.
- 각 노드의 로그에서 `TLS handshake from <address> failed: <error>`를 확인합니다.
  이 기록은 WARN 수준이므로 systemd에서는 `-p err`가 아니라
  `journalctl -u <unit> -p warning`으로 확인합니다. 여기에 `NoKxGroupsInCommon`이
  있으면 해당 주소의 피어가 X25519MLKEM768을 제시하지 않는 것입니다.
- WARN 수준의 `Peer GraphQL request to <ip> refused: <reason>`를 확인합니다.
  Giganto는 피어의 IP에 기록된 단 하나의 이름으로 그 피어에 GraphQL 요청을
  보내며, 그 이름을 정할 수 없으면 아무것도 보내지 않습니다.
  - `no recorded peer identity`: 그 IP에 기록된 이름이 없습니다. 피어의
    `peer_srv_addr`가 `0.0.0.0`이나 `[::]`이거나, NAT 뒤나 여러 주소를 가진
    호스트처럼 피어가 연결해 오는 주소와 다를 수 있습니다.
  - `more than one recorded peer identity`: 두 노드가 한 호스트를 쓰는 경우처럼
    그 IP에 두 개의 이름이 기록되어 있습니다. 기록된 피어는 자동으로 제거되지
    않으므로, 다른 이름으로 인증서를 다시 발급받았거나 주소를 옮긴 피어가 남긴
    항목은 운영자가 `peers`에서 제거해야 합니다.
  - `recorded peer name ... is not a DNS name`: IP 주소처럼 그 IP에 기록된
    이름으로는 인증서를 검증할 수 없습니다.
- Publish 릴레이에서는 ERROR 수준의 `Peer giganto's server name cannot be
  identified for IP <ip>` 또는 `More than one peer giganto server name matches
  IP <ip>`를 확인합니다. 원인과 해결 방법은 각각 위의 `no recorded peer identity`와
  `more than one recorded peer identity`와 같습니다. 피어에 기록된 주소가 실제
  주소와 일치하는지 확인하고, 오래된 항목은 `peers`에서 제거합니다. 릴레이는
  서비스 포트와 관계없이 대상 IP로 이름을 찾으며, ASCII 영문자의 대소문자만 다른
  이름은 같은 이름으로 취급합니다. `not a DNS name` 검사는 GraphQL에만 적용됩니다.

## 세션 패킷이 조회되지 않을 때

Giganto는 세션을 기록한 센서가 알린 모든 그룹의 모든 저장 센서에 요청합니다.
각 저장 센서는 이 노드 또는 같은 클러스터의 다른 노드에 연결되어 있어야
합니다. 여러 그룹에 중복된 센서는 처리 노드마다 한 번만 요청합니다. 공지가
없거나 “센서 자신”이면 기록 센서에 요청하고, 그룹 목록이 비어 있으면 아무
센서에도 요청하지 않습니다. 공지는 연결이 끊기거나 재시작해도 유지되며,
새 공지로 교체하거나 해당 고객의 센서 데이터를 삭제할 때 제거됩니다.
보존 기간 정리는 공지를 제거하지 않습니다.

기록 센서가 연결되지 않았으면 수신 노드는 그 센서를 나열한 모든 피어에
요청하고, 자체 공지가 있으면 직접 처리도 합니다. 피어는 기록 센서가 연결되어
있거나 저장된 공지가 있을 때만 처리하며, 다른 기록 센서 노드로 다시 전달하지
않습니다. 피어가 엔진 형식으로 보낸 요청에도 같은 규칙을 적용합니다. 저장
센서 노드 요청은 연결된 저장 센서에만 원본 그대로 전달합니다. 두 노드 메시지는
피어의 클라이언트 인증서가 있어야 사용할 수 있습니다.

엔진 요청 하나에서 동시에 처리하는 필터는 최대 32개이며, 나머지는 차례를
기다립니다. 각 센서 또는 노드 요청의 제한 시간은 연결 시간을 포함하여
10초이고, 해당 요청을 시작할 때부터 계산합니다.

- `PCAP recording sensor <recording>: no node lists the sensor`는 이 노드와
  나열된 피어 중 기록 센서를 처리할 노드가 없다는 뜻입니다. 저장 센서도 명시된
  `PCAP recording sensor <recording>, storing sensor <storing>: no node lists
  the sensor`이면 저장 센서의 연결과 클러스터 소속을 확인합니다.
- `no node took the request`는 나열된 모든 노드가 거부했거나 연결에 실패했거나
  10초 내 응답하지 않았다는 뜻입니다. 센서 연결, 저장된 공지, 피어 연결을
  확인합니다. 센서 이동 중 이전 노드의 거부는 정상이며 다른 노드가 요청을
  수락하면 오류로 기록하지 않습니다.
- `sensor refused or failed`는 직접 요청에 실패한 기록 센서와 저장 센서를
  명시합니다. `sensor did not answer within 10 seconds`는 저장 센서 응답 시간
  초과입니다. 해당 센서의 패킷 캡처 서비스를 확인합니다. 센서, 노드, 필터별
  요청은 동시에 진행하므로 한 요청의 실패가 다른 요청을 막지 않습니다.
  제한 시간이 지나면 재시도하지 않습니다.
- `gave up PCAP request on shutdown`는 수락한 요청이 종료 과정에서 중단되었다는
  뜻입니다. 확인 응답은 수락을 뜻하며 패킷 전달을 보장하지 않습니다. 이후
  실패를 엔진에 따로 알리지 않으므로 필요하면 다시 요청합니다.

## 동작 중이던 프로세스가 종료될 때

Giganto는 ingest, publish, peer, retention 서브시스템을 관찰합니다.
이들의 진입 작업 중 하나가 스스로 종료되면 노드는 해당 서브시스템 없이
계속 동작하지 않고, 평소와 같은 종료 절차를 수행한 뒤 실패 상태로
종료합니다. 따라서 실패 시 재시작하도록 설정된 서비스 관리자가 노드를
다시 띄웁니다.

- 로그에서 `entry task ended abnormally`를 확인합니다. 이 기록은 작업
  이름(`name`), 노드가 동작 중에 관찰된 것인지 종료 절차에서 회수된
  것인지(`phase`), 무슨 일이 있었는지의 분류(`outcome`은 `early_exit`,
  `error`, `panic`, `cancelled` 중 하나), 그리고 작업이 얼마나 오래
  실행되었는지(`age`)를 담고 있습니다.
- 서브시스템은 실패가 발생한 지점에서 자신의 원인도 함께 남깁니다(예:
  `Ingest subsystem terminated unexpectedly`). 그 줄이 이유를 말해 주고,
  위의 기록이 무엇이 끝났는지를 말해 줍니다.
- `generation ended degraded`는 노드가 이미 종료 절차에 들어간 뒤에
  무언가가 비정상적으로 끝났다는 뜻입니다. 종료 절차는 끝까지 진행되지만,
  종료 상태는 실패를 보고합니다. 설정 재적재만은 예외로, 노드는 다음
  세대를 시작하고 실패 사실은 로그로만 남깁니다.
- `shutdown drain could not read the top-level tracker` 또는 `the web
  PCAP reaper tracker`에 대한 같은 줄은 세대가 degraded로 끝나는 또
  하나의 원인입니다. 앞선 패닉으로 종료 절차의 작업 관리용 잠금 하나가
  못 쓰게 되었다는 뜻입니다. 그래도 종료 절차는 새 작업 수용을 멈추고,
  실행 중이던 작업을 취소했으며, 추적 중인 작업이 모두 반환된 뒤에야
  데이터베이스를 닫았습니다. 이 메시지는 무언가가 중간에 끊겼다는 것이
  아니라 그 지점에 어렵게 도달했다는 기록입니다. 남은 작업 목록 없이
  개수만 보고하며 작업 레지스트리를 읽을 수 없었다고 말하는 드레인
  라운드도 원인이 같습니다.
