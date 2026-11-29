# GraphQL

## mTLS 요구사항

서버는 실행 시 전달된 `--ca-certs` 파일(들)을 읽어 클라이언트 인증서 검증에 사용합니다.
클라이언트는 TLS 단계에서 클라이언트 인증서를 제시할 수 있어야 접속이 성립합니다.

## Playground 접속 방법

Playground는 별도 예외 없이 GraphQL 서버 라우트에 포함되어 있으며,
서버가 mTLS를 요구하므로 브라우저도 클라이언트 인증서를 제시할 수 있어야 합니다.

GraphQL 서버는 `https://<HOST>:<PORT>/graphql/playground`로 접속 가능합니다.

## ARP 프레임

`arpRawEvents`에 `NetworkFilter`를 전달해 ARP 프레임을 페이지 단위로 조회하거나,
`searchArpRawEvents`에 `SearchFilter`를 전달해 조건에 맞는 저장 시각을 찾습니다.
`networkRawEvents`의 시각순 유니온에도 `ArpRawEvent`가 포함됩니다.
클러스터 피어로 전달된 조회에서도 같은 필드를 사용할 수 있습니다.

`ArpRawEvent`는 `time`, `startTime`, `op`, `senderMac`, `senderIp`,
`targetMac`, `targetIp`, `vlan`, `ethSrcMac`, `ethDstMac`, `gratuitous`를
제공합니다. MAC 주소는 `aa:bb:cc:dd:ee:ff`처럼 콜론으로 구분한 소문자 문자열입니다.
VLAN 또는 Ethernet MAC이 없으면 `null`이며, VLAN 0은 `0`으로 유지됩니다.
요청(`1`)과 응답(`2`) 이외의 연산 값도 보존됩니다.
출발지 주소 필터는 `senderIp`에, 목적지 주소 필터는 `targetIp`에 적용됩니다.
ARP에는 포트가 없으므로 포트 필터를 지정하면 모든 ARP 프레임이 제외됩니다.

`time`, 시간 범위, 커서, 병합 순서는 저장 키의 시각을 사용합니다.
`startTime`은 생산자가 제공한 프레임 수신 시각입니다. 같은 센서의 서로 다른 프레임이
시각을 공유하면 수신 시각을 변경하지 않고 저장 키를 다음 빈 나노초로 이동합니다.
같은 시각에 바이트가 동일한 프레임은 한 번만 저장합니다.

내보내기는 `protocol: "arp"`와 `exportType: "json"` 또는
`exportType: "csv"`를 지정합니다. `csv`는 저장 시각, 센서, 클라이언트 레코드의
열 필드를 탭으로 구분하며, 없는 선택 값은 `-`로 표시합니다.
JSON의 페이로드 필드명은 snake_case이고, MAC은 콜론으로 구분한 문자열이며,
없는 값은 명시적인 `null`입니다. 두 형식 모두 시각 메타데이터는 저장 키를 사용하고,
페이로드는 원래 수신 시각을 유지합니다. JSON의 `start_time`은 나노초 단위 정수이고,
TSV에서는 클라이언트의 날짜와 시각 형식으로 표시합니다.
