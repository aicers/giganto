# GraphQL

## mTLS 요구사항

서버는 실행 시 전달된 `--ca-certs` 파일(들)을 읽어 클라이언트 인증서 검증에 사용합니다.
클라이언트는 TLS 단계에서 클라이언트 인증서를 제시할 수 있어야 접속이 성립합니다.

## Playground 접속 방법

Playground는 별도 예외 없이 GraphQL 서버 라우트에 포함되어 있으며,
서버가 mTLS를 요구하므로 브라우저도 클라이언트 인증서를 제시할 수 있어야 합니다.

GraphQL 서버는 `https://<HOST>:<PORT>/graphql/playground`로 접속 가능합니다.

## 네트워크 레코드

네트워크 레코드 형식은 giganto-client 0.44.0의 형식입니다. 현재 레이아웃만
읽습니다. 이전 마이너 릴리스의 데이터 디렉터리는 시작할 때 거부하고 그대로
둡니다. 이전 데이터 디렉터리가 있는 배포는 새로 설치해야 하며, 마이그레이션이나
이전 형식 디코딩은 없습니다. Giganto는 받은 값을 계산, 보정, 검증하지 않고
그대로 저장하고 반환합니다.

아래 필드는 종류별 조회, `networkRawEvents`, `networkSession`, 클러스터 피어로
전달된 조회에서 모두 제공합니다. JSON 내보내기는 레코드의 필드명을 snake_case로 사용합니다. CSV
내보내기는 클라이언트의 레코드 텍스트 형식에 값을 열로 추가하며, 없는 값, 빈
문자열, 빈 목록은 모두 `-`입니다.

FTP와 NFS 레코드는 같은 연결의 레코드 가운데 몇 번째인지를 담습니다.
DCE/RPC(컨텍스트와 요청), LDAP, MQTT, HTTP는 목록 끝에서 빠진 항목의 수를
담습니다. 조회, JSON 내보내기, 스트림 구독자는 이 값을 그대로 받습니다.

CSV 내보내기와 Publish 범위 조회 응답의 행은 저장 시각과 센서 뒤에 giganto-client
0.44.0이 그 레코드에 쓰는 열을 그대로 가집니다. 위의 값은 마지막 세 원본 열보다
앞에 들어가며, DCE/RPC에서는 누락 수와 원본 열 사이에 파이프 필드 네 개가 옵니다.
0.42부터 0.44까지의 릴리스에서는 이 누락 수와 레코드 번호 열이 없었습니다. FTP에서는
레코드 번호와 마지막 세 열 사이에 `logins`와 `omitted_logins`가 옵니다.

### 수집 지점

모든 네트워크 이벤트는 트래픽을 수집한 지점을 포함합니다.

| 필드 | 타입 | 의미 |
| --- | --- | --- |
| `inputPort` | `String!` | 센서 입력 포트의 장치 이름. 없으면 빈 문자열 |
| `channelVlan` | `Int` | 센서가 채널 태그로 읽은 VLAN ID, 아니면 `null` |
| `vlan` | `Int` | 원래 네트워크의 VLAN ID. 태그가 없으면 `null` |

`channelVlan`은 가장 바깥 VLAN 태그의 ID이며, 센서가 그 태그를 채널 태그로 읽을
때만 값이 있습니다. 한 세션의 패킷들이 서로 다른 태그를 가지면 첫 패킷의 값입니다.

JSON 내보내기에서 `input_port`, `channel_vlan`, `vlan`은 모든 네트워크 레코드의
마지막 최상위 키 세 개입니다. CSV에서는 마지막 세 열입니다.

### Community ID와 단방향 표시

다음 두 값은 요청할 때 레코드에서 계산합니다. 저장하지 않으며 내보내기에는
포함되지 않습니다.

| 이벤트 | 필드 | 타입 |
| --- | --- | --- |
| 모든 네트워크 이벤트 | `communityId(seed: Int! = 0)` | `String` |
| `ConnRawEvent` | `oneWay` | `Boolean!` |

- `communityId`는 레코드의 Community ID v1이며, 같은 `seed`를 쓰는 도구들 사이에서
  세션을 식별합니다. `ArpRawEvent`에서는 `null`입니다. 별칭을 사용하면 한 조회에서
  여러 `seed`의 값을 요청할 수 있습니다.
- `seed`가 0~65535를 벗어나면 조회 전체가 실패합니다.
- `oneWay`는 `origPkts`와 `respPkts` 중 정확히 하나가 0이면 `true`입니다. 둘 다
  0이면 양을 알 수 없으므로 `false`입니다. `continued`인 레코드에서는 그 레코드만을
  나타냅니다. 연결의 앞부분에서 양쪽이 모두 보였을 수 있기 때문입니다.

### 네트워크 레코드 필터

`networkRawEvents`를 포함해 `NetworkFilter`를 받는 모든 조회는 센서, 시간, 주소,
포트 조건 외에 다음 조건을 받습니다. 클러스터 피어로 전달된 조회에도 똑같이
적용됩니다.

| 필드 | 타입 | 일치하는 레코드 |
| --- | --- | --- |
| `hosts` | `[IpRange!]` | 출발지나 목적지 주소가 한 범위 안인 레코드 |
| `ports` | `[PortRange!]` | 출발지나 목적지 포트가 한 범위 안인 레코드 |
| `protos` | `[Int!]`, 0~255 | 전송 프로토콜 번호가 목록에 있는 레코드 |
| `vlans` | `[Int!]`, 0~65535 | `vlan`이 목록에 있는 레코드 |
| `channels` | `[CaptureChannel!]` | 수집 채널이 한 항목과 같은 레코드 |
| `origL2Bytes` | `ByteRange` | `origL2Bytes`가 범위 안인 레코드 |
| `respL2Bytes` | `ByteRange` | `respL2Bytes`가 범위 안인 레코드 |
| `totalL2Bytes` | `ByteRange` | 두 값의 합이 범위 안인 레코드 |
| `communityId` | `String` | Community ID가 값과 같은 레코드 |
| `detections` | `[Detection!]` | 한 항목을 만족하는 레코드. `EXCLUDE`이면 만족하는 항목이 없는 레코드 |
| `direction` | `TrafficDirection` | 주소가 해당 방향인 레코드 |

- 레코드는 지정한 모든 조건을 만족해야 합니다. 한 목록 안에서는 어느 한 값과
  일치하면 됩니다.
- `null`이거나 생략한 조건은 조건이 없는 것입니다. 빈 목록은 어떤 레코드와도
  일치하지 않습니다. 다만 모드가 `EXCLUDE`인 `detections`는 빈 목록일 때 모든
  레코드와 일치합니다.
- `CaptureChannel`은 `inputPort`(`String!`)와 `channelVlan`(`Int`)을 가지며, 둘 다
  레코드의 값과 같아야 일치합니다. `channelVlan`이 `null`이거나 생략되면 모든
  채널이 아니라 채널 태그가 없음을 뜻합니다. 빈 `inputPort`는 입력 포트가 없는
  레코드와 일치합니다.
- `ByteRange`는 `min`과 `max`(`StringNumberU64`)를 가집니다. 시간, 주소, 포트
  범위의 `end`와 달리 둘 다 경계값을 포함하며, 생략한 쪽은 제한이 없습니다. 합이
  `StringNumberU64`의 최댓값을 넘으면 어떤 `max`에도 들지 않습니다.
- 값은 저장된 그대로 비교합니다. Zeek에서 가져온 레코드는 프레임 바이트가 0이므로
  `min`이 0보다 크면 제외됩니다.

조건에 필요한 값이 없는 레코드는 다음과 같이 처리합니다.

- `protos`는 `proto` 필드가 없는 종류를 고정된 번호로 비교합니다.
  `TcpSynRawEvent`는 6, `MdnsRawEvent`, `LlmnrRawEvent`, `NbnsRawEvent`,
  `SsdpRawEvent`, `Dhcpv6RawEvent`는 17, `NdpRawEvent`는 58입니다.
  `ArpRawEvent`는 일치하지 않습니다.
- `vlans`는 VLAN이 없는 레코드와 일치하지 않습니다.
- `origL2Bytes`, `respL2Bytes`, `totalL2Bytes`는 양쪽 경계를 모두 생략해도 프레임
  바이트 수가 없는 종류와 일치하지 않습니다. `ArpRawEvent`, `NdpRawEvent`,
  `TcpSynRawEvent`, `MdnsRawEvent`, `LlmnrRawEvent`, `NbnsRawEvent`,
  `SsdpRawEvent`, `Dhcpv6RawEvent`가 그렇습니다.

#### 양쪽 주소 또는 포트로 조회

`hosts`와 `ports`는 기존 `IpRange`, `PortRange`를 사용합니다. `start`는
포함하고 `end`는 제외하며, 생략한 경계에는 제한이 없습니다. 어느 쪽이든 한 범위에
들면 일치하고, 범위가 겹쳐도 레코드는 한 번만 반환됩니다. 두 조건은 독립적이므로
출발지 주소가 `hosts`에 들고 목적지 포트가 `ports`에 들어도, 반대여도 일치합니다.
`origAddr`, `respAddr`, `origPort`, `respPort`를 비롯한 다른 모든 조건도 함께
만족해야 합니다. `null`이나 생략은 조건이 없는 것이고 빈 목록은 아무것도
일치하지 않습니다. 잘못된 주소는 조회 오류가 됩니다.

ICMP, ARP, NDP는 포트가 없으므로 `[{}]`처럼 경계가 없는 `ports`에도 일치하지
않습니다. `hosts`는 `origAddr`, `respAddr`와 같은 주소를 사용하며, ARP에서는
`senderIp`, `targetIp`입니다.

모든 IPv4 주소는 모든 IPv6 주소보다 앞에 정렬됩니다. 따라서 IPv4 `start`만
지정하고 `end`를 생략하면 모든 IPv6 주소도 포함합니다. CIDR 블록은 호출자가
다음과 같이 범위로 변환합니다.

| CIDR 블록 | `hosts` |
| --- | --- |
| `192.0.2.0/24` | `[{ start: "192.0.2.0", end: "192.0.3.0" }]` |
| `255.255.255.0/24` | `[{ start: "255.255.255.0", end: "::" }]` |
| `2001:db8::/32` | `[{ start: "2001:db8::", end: "2001:db9::" }]` |
| `ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00/120` | 아래 예시 참고 |

```graphql
hosts: [{ start: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00" }]
```

`end: "::"`는 255.255.255.255까지 포함하고 IPv6 주소는 제외합니다. 마지막 IPv6
주소까지 이르는 블록은 `end`를 생략합니다. API는 CIDR 표기 자체를 받지 않습니다.

#### Community ID와 탐지 목록

`communityId`와 `detections`는 `communityIdSeed`(`Int`, 0~65535)로 계산한 Community
ID를 비교합니다. `communityIdSeed`가 `null`이거나 생략되면 0입니다. `ArpRawEvent`는
Community ID가 없으므로 `communityId`와 일치하지 않고 어떤 탐지도 만족하지
않습니다.

`Detection`은 한 세션에서 탐지가 일어난 시각을 나타냅니다.

| 필드 | 타입 | 의미 |
| --- | --- | --- |
| `communityId` | `String!` | `communityIdSeed`로 계산한 Community ID |
| `inputPort` | `String!` | 입력 포트. 없으면 빈 문자열 |
| `channelVlan` | `Int` | 채널 VLAN. `null`이거나 생략하면 채널 태그 없음 |
| `times` | `[DateTime!]!` | 탐지 시각 |

- 레코드의 Community ID, `inputPort`, `channelVlan`이 항목의 값과 같고, `times` 중
  하나 이상이 레코드의 `startTime`과 `time` 사이에 있으면 그 항목을 만족합니다. 양
  끝을 모두 포함하며, 시각은 나노초 단위로 비교합니다.
- `startTime`이 0(`1970-01-01T00:00:00Z`)인 레코드는 시작 시각을 알 수 없으므로
  레코드의 `time`과 같은 시각만 인정합니다.
- Zeek에서 가져온 레코드는 시작 시각으로 저장되므로, 그 연결에서 나중에 일어난
  탐지는 레코드와 일치하지 않습니다.
- `detectionsMode`는 `INCLUDE` 또는 `EXCLUDE`이며, `null`이거나 생략하면
  `INCLUDE`입니다. `INCLUDE`는 하나 이상의 항목을 만족하는 레코드를, `EXCLUDE`는 그
  밖의 모든 레코드를 반환합니다. 빈 목록이면 `INCLUDE`는 아무것도 반환하지 않고
  `EXCLUDE`는 모두 반환합니다. `detections`가 없으면 모드는 효과가 없습니다.
- 항목과 시각의 순서나 중복은 결과에 영향을 주지 않습니다.
- 항목이 10,000개를 넘거나 모든 항목의 시각이 합쳐서 50,000개를 넘으면
  `extensions.code`가 `TOO_MANY_DETECTIONS`인 오류로 거부합니다. 중복된 항목과
  시각도 셉니다.

#### 방향

`direction`은 `origAddr`와 `respAddr`가 적용되는 주소를 `internalNetworks`의 범위와
비교합니다. 하나 이상의 범위에 속하는 주소가 내부 주소입니다.

| 값 | 출발지 | 목적지 |
| --- | --- | --- |
| `OUTBOUND` | 내부 | 외부 |
| `INBOUND` | 외부 | 내부 |
| `INTERNAL` | 내부 | 내부 |

- 두 주소가 모두 외부인 레코드는 어떤 방향과도 일치하지 않습니다.
- `internalNetworks`는 `InternalNetwork`의 목록이며, 각 항목은 `start`와 `end`
  주소(`String!`)를 가집니다. `origAddr`, `respAddr`의 `end`와 달리 **둘 다 범위에
  포함됩니다**. 한 목록에 IPv4 범위와 IPv6 범위를 함께 넣을 수 있습니다.
- 빈 목록이면 모든 주소가 외부이므로 일치하는 레코드가 없습니다. `direction`을
  지정하고 목록이 `null`이거나 생략되면 거부합니다.
- `direction` 없이 지정한 `internalNetworks`는 효과가 없습니다.

#### 거부하는 조건

다음 경우에는 레코드를 반환하지 않고 조회 전체가 실패합니다.

- `communityIdSeed`가 0~65535를 벗어난 경우
- `direction`을 지정했는데 `internalNetworks`가 `null`이거나 생략된 경우
- `internalNetworks`의 범위에 잘못된 주소가 있거나, 시작이 끝보다 뒤이거나, 시작과
  끝의 IP 버전이 다른 경우. `direction`이 없어도 거부합니다.
- `detections`가 제한을 넘은 경우

다음 조회는 한 세션의 외부로 나가는 레코드 중 지정한 시각에 탐지가 일어난 레코드를
제외하고 반환합니다.

```graphql
{
  networkRawEvents(
    filter: {
      sensor: "sensor1"
      communityId: "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
      detections: [
        {
          communityId: "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
          inputPort: "0000:3b:00.0"
          channelVlan: 100
          times: ["2026-01-01T00:00:00.000000001Z"]
        }
      ]
      detectionsMode: EXCLUDE
      direction: OUTBOUND
      internalNetworks: [
        { start: "10.0.0.0", end: "10.255.255.255" }
        { start: "fd00::", end: "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" }
      ]
    }
    first: 100
  ) {
    edges {
      node {
        ... on ConnRawEvent {
          communityId
          otherSeed: communityId(seed: 1)
          oneWay
        }
      }
    }
  }
}
```

#### 그 밖의 조건 예시

다음 조회는 두 채널(하나는 채널 태그 없음)에서 1GB 이상을 전송한 TCP와 UDP
레코드를 반환합니다.

```graphql
{
  networkRawEvents(
    filter: {
      sensor: "sensor1"
      protos: [6, 17]
      channels: [
        { inputPort: "0000:3b:00.0", channelVlan: 100 }
        { inputPort: "0000:3b:00.1" }
      ]
      totalL2Bytes: { min: "1000000000" }
    }
    first: 100
  ) {
    edges {
      node {
        __typename
      }
    }
  }
}
```

### 조회가 훑는 레코드 수 제한

조회는 페이지가 끝날 때까지 시간 범위에 있는 센서의 모든 레코드를 읽으므로, 긴
범위에 좁은 조건을 주면 오래 걸릴 수 있습니다. `networkRawEvents`를 포함해
`NetworkFilter`를 받는 모든 조회는 한 번에 훑을 최대 레코드 수인
`scanLimit`(`Int`)을 받습니다. 1 이상이어야 하며, 더 작으면 오류입니다. 생략하거나
`null`이면 제한이 없습니다.

제한은 센서, 시간 범위, 커서 외의 조건을 적용하기 전의 레코드를 셉니다. 조건에
맞지 않는 레코드와 디코딩할 수 없는 레코드도 셉니다. `networkRawEvents`는 모든
종류의 레코드를 병합 순서대로 함께 셉니다.

페이지는 가득 차고 일치하는 레코드를 하나 더 찾았을 때 끝납니다. 그 레코드를
찾으며 읽은 레코드도 셉니다. 레코드를 `scanLimit`개 훑었고, 페이지가 끝나지
않았으며, 범위에 레코드가 하나 이상 남아 있으면 조회는 제한에서 멈춥니다. 이때
연결은 `pageInfo` 옆에 멈춘 위치를 제공합니다.

| 필드 | 타입 | 제한에서 멈췄을 때 | 그 외 |
| --- | --- | --- | --- |
| `scanCursor` | `String` | 마지막으로 훑은 레코드의 커서 | `null` |
| `scannedTo` | `DateTime` | 그 레코드의 저장 키 시각 | `null` |

**제한에서 멈춘 조회의 페이지는 뒤에 레코드가 더 있어도 요청보다 적은 레코드를
담거나 비어 있을 수 있습니다.** 이때 `hasNextPage`가 `true`이고, 역방향이면
`hasPreviousPage`가 `true`입니다. 빈 페이지를 데이터의 끝으로 보지 마십시오.
일치하는 레코드가 남지 않았음은 페이지 플래그가 `false`일 때만 알 수 있습니다.

조회 방향의 페이지 플래그가 `true`인 동안 다음 커서를 그대로 전달해 조회를
반복하면 이어집니다.

| 방향 | 페이지 플래그 | 전달할 인자 | `scanCursor`가 있을 때 | `scanCursor`가 `null`일 때 |
| --- | --- | --- | --- | --- |
| 정방향 | `hasNextPage` | `after` | `scanCursor` | `endCursor` |
| 역방향 | `hasPreviousPage` | `before` | `scanCursor` | `startCursor` |

조회는 커서 다음 레코드부터 이어지며, 커서의 레코드는 다시 세지 않습니다. 커서를
끝까지 따라가면 제한 없는 조회 한 번과 같은 레코드를 얻습니다. 클러스터 피어로
전달된 조회도 똑같이 동작합니다.

다음 조회는 레코드를 최대 100,000개 훑습니다.

```graphql
{
  networkRawEvents(
    filter: { sensor: "sensor1", vlans: [100] }
    first: 100
    scanLimit: 100000
  ) {
    scanCursor
    scannedTo
    pageInfo {
      hasNextPage
      endCursor
    }
    edges {
      node {
        __typename
      }
    }
  }
}
```

### 최근 수집 지점 목록

`captureOrigins`는 센서가 최근 `Conn` 레코드로 보고한 수집 지점을 나열합니다.
`sensor`(`String!`), `time`(`TimeRange!`), `scanLimit`(`Int!`)을 받습니다. 시간
범위는 `start`를 포함하고 `end`를 포함하지 않으며, 어느 쪽이든 생략할 수 있습니다.

```graphql
{
  captureOrigins(
    sensor: "sensor1"
    time: { start: "2026-01-01T00:00:00Z" }
    scanLimit: 100000
  ) {
    origins {
      inputPort
      channelVlan
      lastSeen
    }
    scannedTo
  }
}
```

| 필드 | 타입 | 의미 |
| --- | --- | --- |
| `origins` | `[CaptureOrigin!]!` | 서로 다른 포트와 태그의 쌍. 각각 한 번 |
| `scannedTo` | `DateTime` | 범위 전체를 훑었으면 `null` |

`CaptureOrigin`은 `inputPort`(`String!`), `channelVlan`(`Int`), 그리고 그 쌍이
마지막으로 나타난 저장 키 시각인 `lastSeen`(`DateTime!`)을 가집니다.

- 가장 최근 레코드부터 역방향으로 훑으며, `origins`는 `lastSeen`이 최근인
  순서입니다.
- `scanLimit`은 디코딩할 수 없는 레코드까지 세며 1 이상이어야 합니다. 범위에
  레코드를 남기고 제한에서 멈추면 `scannedTo`는 마지막으로 훑은 레코드의
  시각입니다. 그 시각 이전에만 나타난 쌍은 목록에 없습니다.
- 값은 빈 `inputPort`와 모든 태그 번호를 포함해 저장된 그대로 반환합니다.
  `channelVlan`이 `null`이면 채널 태그가 없음을 뜻하며, 별개의 쌍입니다.
- 담당하는 노드가 없는 센서의 목록은 비어 있습니다.

### 레코드가 속한 세션 전체 찾기

연결 하나가 여러 `Conn` 레코드를 남길 수 있습니다. 센서는 15초 동안 유휴 상태인
연결을 닫고, 트래픽이 다시 흐르면 새 레코드를 씁니다. 여기서는 이 `Conn` 레코드를
**조각**이라고 부릅니다. `Http`나 `Dns` 같은 다른 종류의 레코드는 같은 연결의
일부를 설명합니다. `networkSession`은 한 레코드가 속한 세션의 조각과 그 밖의
레코드를 반환합니다. 세션은 조회할 때 조합하며 저장하지 않습니다.

| 인자 | 타입 | 의미 |
| --- | --- | --- |
| `sensor` | `String!` | 레코드의 센서 |
| `communityId` | `String!` | `communityIdSeed`에 대한 레코드의 Community ID |
| `communityIdSeed` | `Int! = 0` | 시드. 0~65535 |
| `time` | `DateTime!` | 레코드의 `time` |
| `origin` | `CaptureChannel!` | 레코드의 `inputPort`와 `channelVlan` |
| `range` | `Int! = 86400` | 방향마다 훑을 범위(초). 1~604800 |
| `scanLimit` | `Int!` | 방향마다 훑을 최대 레코드 수. 1 이상 |
| `resumeBack` | `String` | 이전 레코드 쪽으로 이어 가는 토큰 |
| `resumeForward` | `String` | 이후 레코드 쪽으로 이어 가는 토큰 |

센서, Community ID, `inputPort`, `channelVlan`이 모두 인자와 같은 레코드가
일치합니다. `channelVlan`이 `null`이거나 생략되면 아무 태그나가 아니라 채널 태그가
없음을 뜻합니다. `vlan`은 비교하지 않습니다. `ArpRawEvent`는 Community ID가 없어
일치하지 않습니다.

```graphql
{
  networkSession(
    sensor: "sensor1"
    communityId: "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
    time: "2026-01-01T00:00:00.000000001Z"
    origin: { inputPort: "0000:3b:00.0", channelVlan: 100 }
    scanLimit: 100000
  ) {
    connFound
    conns {
      time
      startTime
      connState
    }
    records {
      __typename
      ... on HttpRawEvent {
        time
        uri
      }
    }
    resumeBack
    resumeForward
    scanLimitReached
  }
}
```

| 필드 | 타입 | 의미 |
| --- | --- | --- |
| `connFound` | `Boolean!` | `time`을 덮는 조각을 찾았는지 여부 |
| `conns` | `[ConnRawEvent!]!` | 세션의 조각. 시간 순서 |
| `records` | `[NetworkRawEvents!]!` | 일치하는 다른 종류의 레코드 |
| `resumeBack` | `String` | 이전 레코드 쪽 토큰 또는 `null` |
| `resumeForward` | `String` | 이후 레코드 쪽 토큰 또는 `null` |
| `scanLimitReached` | `Boolean!` | 어느 방향이 `scanLimit`에서 멈췄는지 여부 |

이 요청이 이어받은 이전 요청에서 조각을 찾았어도 `connFound`는 `true`입니다.
`records`는 시간 순서이며, 시각이 같으면 `networkRawEvents`와 같은 종류
순서입니다.

#### 조각을 잇는 규칙

`Conn`은 끝난 시각으로 저장됩니다. 따라서 `time`을 덮는 조각은 `time` 이후(같은
시각 포함)의 일치하는 `Conn` 중 `startTime`이 `time`보다 늦지 않은 첫 레코드입니다.
더 늦게 시작한 `Conn`은 건너뜁니다. 세션은 그 조각에서 양방향으로 다음 일치하는
`Conn`을 하나씩 이어 가며, 이웃한 두 조각이 이어지는 동안 늘어납니다.

| 프로토콜 | 이웃한 두 조각이 이어지는 조건 |
| --- | --- |
| TCP | 앞 조각을 유휴 타이머가 닫았고, 뒤 조각이 `continued`이거나 SYN이 없음. 둘 사이의 시간은 상관없음 |
| UDP | 뒤 조각이 앞 조각의 `time`부터 300초 이내에 시작함 |
| 그 밖 | 이어지지 않음 |

`connState`에서 `T`는 유휴 타이머가 연결을 닫았음을, `S`와 `h`는 각각 출발지와
목적지의 SYN을 보았음을 뜻합니다. 대소문자를 구분합니다.

세션의 구간은 첫 조각의 `startTime`부터 마지막 조각의 `time`까지이며 양 끝을
포함합니다. `time`이 이 구간에 있는 다른 종류의 레코드가 세션에 속합니다.

#### 이어서 조회하고 세션 조합하기

`scanLimit`에서 멈췄든 `range`의 끝에서 멈췄든, 완료되지 않은 방향마다 토큰을
반환합니다. 그 방향에서 더 이어질 조각이 없고 세션의 레코드를 모두 읽었으면
완료된 것이며, 토큰은 `null`입니다.

1. `scanLimitReached`가 `true`인 동안 응답의 토큰으로 요청을 반복합니다. `false`인데
   토큰이 남아 있으면, 더 큰 `range`를 주거나 그 뒤에 저장된 레코드가 있어야만 더
   찾을 수 있습니다. `range`와 `scanLimit`은 요청마다 바꿀 수 있지만 나머지 인자는
   바꿀 수 없습니다.
2. `connFound`가 `false`인 동안에는 두 토큰을 모두 전달합니다. 그 뒤에는 한 방향만
   이어 갈 수 있습니다. 토큰을 생략한 방향은 훑지 않으며 응답의 토큰도 `null`이므로,
   가지고 있던 토큰을 보관하십시오.
3. 모든 응답의 `conns`와 `records`를 보관합니다. 같은 레코드를 두 번 반환하지 않으며,
   응답에는 그 요청이 찾은 것만 있습니다.
4. `connFound`가 `true`가 되면, 지금까지의 모든 `conns`와 그 구간에 있는 `records`가
   세션입니다. 나중에 찾은 조각이 구간을 넓힐 수 있으므로, 구간 밖의 레코드도 그
   방향이 완료될 때까지 보관합니다.

결과는 조회를 어떻게 나누었는지와 무관합니다. `connFound`가 `false`인 동안 `conns`는
비어 있고, `records`에는 지금까지 훑은 일치하는 레코드가 있습니다. 이때 역방향
조회는 가장 가까운 이전의 일치하는 `Conn` 앞에서 기다리며, 그 `Conn`은 세션에 속하는
것으로 밝혀지면 나중에 반환됩니다.

토큰의 내용은 공개된 형식이 아니며, Giganto는 토큰을 위해 아무것도 저장하지
않습니다. `scanLimit`은 `networkRawEvents`처럼 비교하기 전의 레코드를 세며 방향마다
따로 적용됩니다. 응답의 크기를 제한하는 것은 `scanLimit`뿐입니다.

다음 경우 조회가 실패합니다.

- `communityIdSeed`, `scanLimit`, `range`가 허용 범위를 벗어난 경우. 최댓값보다 큰
  `range`를 최댓값으로 줄이지 않습니다.
- 토큰의 형식이 잘못되었거나, 다른 방향 또는 다른 `sensor`, `communityId`,
  `communityIdSeed`, `time`, `origin`에 대해 발급된 경우
- 토큰을 하나만 주었는데 `connFound`가 `false`인 응답의 토큰인 경우, 또는 두 토큰이
  `connFound`가 서로 다른 응답에서 온 경우

#### 세션 조회의 한계

- 아직 끝나지 않은 연결에는 `Conn`이 없으므로 `connFound`가 `false`입니다.
- `time`이 두 조각 사이에 있는 레코드는 어느 조각도 덮지 않으므로 `connFound`가
  `false`입니다. 조각 안에 있는 레코드의 `time`으로 조회하십시오.
- Zeek에서 가져온 `Conn` 레코드는 시작 시각으로 저장되며 `connState` 글자의 의미도
  다릅니다. 세션을 찾지 못하거나 잘못 이을 수 있습니다.
- `Icmp`에는 `Conn`이 없습니다. `Icmp` 레코드는 각각 하나의 세션이므로 이 조회를
  호출할 필요가 없습니다.
- 클러스터 피어가 담당하는 센서도 같은 방식으로 조회합니다. 담당하는 노드가 없는
  센서는 `connFound`가 `false`이고 목록이 비어 있으며 토큰이 없습니다.

### 레코드별 필드

| 이벤트 | 필드 | 타입 |
| --- | --- | --- |
| `ConnRawEvent` | `continued` | `Boolean!` |
| `ConnRawEvent` | `origMissedBytes`, `respMissedBytes` | `StringNumberU64!` |
| `TlsRawEvent` | `ja4` | `String!` |
| `HttpRawEvent` | `fileSha256` | `[String!]!` |
| `FtpRawEvent`, `NfsRawEvent` | `part` | `StringNumberU32!` |
| `DceRpcRawEvent` | `omittedContexts`, `omittedRequests` | `StringNumberU64!` |
| `LdapRawEvent` | `omittedOperations` | `StringNumberU64!` |
| `MqttRawEvent` | `omittedSubscriptions` | `StringNumberU64!` |
| `HttpRawEvent` | `omittedFiles` | `StringNumberU64!` |
| `FtpCommandRawEvent` | `time` | `DateTime!` |
| `FtpCommandRawEvent` | `fileSha256`, `user` | `String!` |
| `FtpRawEvent` | `logins` | `[FtpLogin!]!` |
| `FtpRawEvent` | `omittedLogins` | `StringNumberU64!` |
| `FtpLogin` | `time` | `DateTime!` |
| `FtpLogin` | `user`, `replyCode` | `String!` |
| `SmtpRawEvent` | `messageSha256` | `String!` |
| `LdapRawEvent` | `times` | `[DateTime!]!` |
| `RadiusRawEvent` | `acctSessionTime` | `StringNumberU32` |
| `RadiusRawEvent` | `acctTerminateCause` | `StringNumberU32` |
| `RadiusRawEvent` | `framedIpv6Addrs`, `framedIpv6Prefixes` | `[String!]!` |
| `RadiusRawEvent` | `framedInterfaceId` | `String` |
| `DhcpRawEvent` | `optionCodes` | `[Int!]!` |
| `DhcpRawEvent` | `maxMsgSize` | `Int` |

- `part`는 1부터 시작합니다. 하나의 FTP 또는 NFS 연결에 여러 레코드가 있을 수
  있으며, 각 레코드는 자기 구간의 시간, 수, 목록만 담습니다. 연결 수를 셀 때는
  `part`가 1인 레코드만 셉니다. 알 수 없는 값도 1입니다. 이 두 종류의
  `startTime`은 이 레코드의 첫 패킷 시각이고, `duration`은 첫 패킷부터 마지막
  패킷까지의 나노초이며, 패킷 수와 바이트 수는 이 레코드의 값입니다.
  FTP의 `user`와 `password`는 이 구간에서 마지막으로 보낸 값이며, 없으면 빈
  문자열입니다.
- `omittedContexts`와 `omittedRequests`는 DCE/RPC의 `context`와 `request`에서
  마지막 항목 뒤에 빠진 항목의 수를 각각 셉니다. 요청이 `context`에 없는
  컨텍스트 ID를 가리킬 수도 있습니다.
- `omittedOperations`는 LDAP의 `opcode`, `result`, `diagnosticMessage`,
  `object`, `argument`, `times` 끝에서 빠진 항목의 수입니다.
  `omittedSubscriptions`는 MQTT의 `subscribe`, `subackReason`에,
  `omittedFiles`는 HTTP의 `filenames`, `mimeTypes`, `fileSha256`에 같은 의미로
  적용됩니다. 수를 공유하는 목록들은 같은 위치에서 끝나므로 항목 간 대응이
  유지됩니다. 0은 끝에서 빠진 항목이 없다는 뜻이며, 생산자가 트래픽의 모든
  항목을 목록에 담았다는 뜻은 아닙니다.
- 연결의 `continued`는 이 TCP 레코드가 유휴 타이머로 닫힌 같은 연결의 이전
  레코드를 이어받으면 `true`입니다. 알 수 없으면 `false`입니다.
- `origMissedBytes`, `respMissedBytes`는 양쪽이 보낸 바이트 중 센서가 보지 못한
  바이트 수이며, 알 수 없으면 0입니다. TCP의 `origBytes`, `respBytes`는 이 값을
  포함합니다.
- `ja4`는 JA4 TLS 클라이언트 지문이며, 알 수 없으면 빈 문자열입니다.
- HTTP 이벤트의 `fileSha256`은 각 파일의 SHA-256을 `filenames`와 같은 위치에
  담습니다. 해시를 알 수 없는 파일의 위치에는 빈 문자열이 있습니다. CSV에서는 그
  위치를 비워 둡니다. 해시 없는 파일이 하나면 빈 열, 둘이면 `,`, 파일이 없으면
  `-`입니다.
- FTP 명령의 `time`, `fileSha256`, `user`는 각각 명령 시각, 전송한 파일의 SHA-256,
  명령을 실행할 때 로그인한 사용자입니다. 시각을 알 수 없으면 Unix epoch이고,
  나머지는 알 수 없으면 빈 문자열입니다.
- FTP 이벤트의 `logins`는 레코드의 구간에서 본 로그인 시도를 시작된 순서대로
  나열합니다. 시도는 `USER` 명령으로 시작하거나, 진행 중인 시도가 없을 때의 `PASS`
  명령으로 시작합니다. 시도를 수락하거나 거부하는 응답으로 끝나며, 다른 `USER`가 먼저
  오거나 연결이 끝나는 경우처럼 응답 없이 끝나기도 합니다. 비밀번호는 담지 않습니다.
- 시도의 `time`은 시도를 시작한 명령의 시각이며, 알 수 없으면 Unix epoch입니다.
  시도는 끝날 때 기록 중이던 레코드에 들어가므로, `time`이 그 레코드의
  `startTime`보다 앞설 수 있습니다. `user`는 서버의 수락 여부와 관계없이 전송된
  사용자 이름이며, `PASS`로 시작한 시도처럼 알 수 없으면 빈 문자열입니다.
- 시도의 `replyCode`는 시도를 끝낸 응답의 코드입니다. `200`부터 `299`까지는 서버가
  로그인을 수락했다는 뜻이고, `400` 이상은 이유와 관계없이 수락하지 않았다는
  뜻입니다. `331`처럼 `100`부터 `199`까지와 `300`부터 `399`까지의 코드는 시도를 끝내지
  않습니다. 시도를 끝내는 응답을 보지 못했으면 빈 문자열이며, 결과는 알 수 없습니다.
- `omittedLogins`는 레코드의 시도 가운데 `logins`에서 빠진 시도의 수입니다. 빠진
  시도는 나열된 시도의 앞, 사이, 뒤 어디에나 있을 수 있습니다. `logins`가 비어 있고
  `omittedLogins`가 0이면 시도를 보지 못했거나 센서가 시도를 기록하지 않는다는
  뜻이며, 아무도 로그인하지 않았다는 뜻이 아닙니다.
- `messageSha256`은 첨부 파일이 아닌 메일 메시지 전체의 SHA-256이며, 알 수 없으면
  빈 문자열입니다.
- `times`는 각 LDAP 연산의 시각을 `opcode`와 같은 위치에 담습니다. 알 수 없으면 빈
  목록입니다.
- `acctSessionTime`, `acctTerminateCause`는 RADIUS 속성 46과 49이며, 없으면
  `null`입니다. `framedIpv6Addrs`(속성 168)는 주소 목록,
  `framedIpv6Prefixes`(97)는 `주소/길이` 문자열 목록이고, 없으면 모두 빈
  목록입니다. `framedInterfaceId`(96)는 소문자 16진수 16자리이며, 없으면
  `null`입니다.
- `optionCodes`는 0과 255를 제외한 DHCP 옵션 코드를 받은 순서대로 담으며, 알 수
  없으면 빈 목록입니다. `maxMsgSize`는 옵션 57이며, 없으면 `null`입니다.

JSON 내보내기에서 정수는 숫자이고, 시각은 `start_time`처럼 나노초 단위
정수입니다. FTP 명령이나 로그인 시도의 시각을 알 수 없으면 `0`입니다. `logins`는
`time`, `user`, `reply_code`를 가진 객체의 배열이고, `omitted_logins`는 숫자입니다.
`framed_ipv6_addrs`,
`framed_ipv6_prefixes`, `framed_interface_id`는 GraphQL과 같은 텍스트입니다. 없는
선택 값은 `null`, 빈 목록은 `[]`, 빈 문자열은 `""`입니다. 새 키는 기존 키 뒤,
수집 지점의 세 키 앞에 옵니다.

`part`, `omitted_contexts`, `omitted_requests`, `omitted_operations`,
`omitted_subscriptions`, `omitted_files` 키는 숫자이며, 기존 키 뒤와 수집 지점의
마지막 세 키 앞에 옵니다. FTP의 JSON에서는 `part`가 `omitted_logins` 뒤에 오고,
CSV에서는 클라이언트 형식대로 `logins`, `omitted_logins` 앞에 옵니다. 기존 CSV
열의 위치는 그대로입니다. 범위 응답을 받는 클라이언트는 열의 수를 세므로,
같은 giganto-client 0.44.0 릴리스를 사용하는 클라이언트와 함께 배포해야 합니다.

### SMB

`SmbRawEvent`는 세션 설정, 트리 연결, 열린 파일 하나 또는 한 세션의 암호화된
트래픽을 나타냅니다.

| 필드 | 타입 | 의미와 알 수 없을 때의 값 |
| --- | --- | --- |
| `command` | `Int!` | 명령 번호. 암호화로 가려지면 65535 |
| `fid` | `String!` | 파일 ID. 파일에 관한 레코드가 아니면 모두 0 |
| `dialect` | `Int!` | 협상된 dialect. SMB1은 1, SMB2/3이지만 버전을 알 수 없으면 767 (0x02ff), 그조차 알 수 없으면 0 <!-- markdownlint-disable-line MD013 --> |
| `status` | `StringNumberU32!` | NT 상태. 알 수 없으면 4294967295 |
| `sessionId` | `StringNumberU64!` | 세션 ID. 알 수 없으면 0 |
| `treeId` | `StringNumberU32!` | 트리 연결 ID. 알 수 없으면 0 |
| `user`, `domain` | `String!` | 세션의 계정. 알 수 없으면 빈 문자열 |
| `desiredAccess` | `StringNumberU32!` | 요청한 접근 마스크. 알 수 없으면 0 |
| `createDisposition` | `StringNumberU32!` | 요청한 생성 방식. 알 수 없으면 0 |
| `createAction` | `StringNumberU32!` | 열기 결과. 알 수 없으면 4294967295 |
| `readBytes` | `StringNumberU64!` | 파일에서 읽은 바이트. 알 수 없으면 0 |
| `writeBytes` | `StringNumberU64!` | 파일에 쓴 바이트. 알 수 없으면 0 |
| `newFileName` | `String!` | 수락된 이름 변경의 새 이름. 아니면 빈 문자열 |
| `deleted` | `Boolean!` | 서버가 파일 삭제 요청을 수락했는지 여부 |
| `encrypted` | `Boolean!` | SMB3 암호화 또는 명령 헤더를 덮는 압축이 내용을 가리는지 여부 |
| `continued` | `Boolean!` | 새로 시작한 것이 없는 레코드인지 여부 |
| `previousSessionId` | `StringNumberU64!` | 대체한 끊긴 세션. 없으면 0 |
| `serverGuid` | `String!` | 서버의 GUID. 알 수 없으면 모두 0 |

- `command`는 SMB1 또는 SMB2 명령 번호이며, 어느 쪽인지는 `dialect`로 구분합니다.
- `fid`는 패킷 순서의 16바이트를 소문자 16진수 32자리로 나타냅니다. SMB1 파일 ID는
  앞 2바이트(리틀 엔디언)를 차지하고 나머지는 0입니다. `fid`는 이전에 숫자였으며,
  이제 GraphQL과 JSON 내보내기에서 문자열입니다.
- `status`는 레코드를 시작한 명령(세션 설정, 트리 연결 또는 열기)에 대한 최종
  응답입니다.
- SMB1에서 `sessionId`는 UID, `treeId`는 TID입니다.
- `createDisposition`의 0은 실제 값(supersede)이기도 합니다.
- `createAction`은 0 대체됨, 1 열림, 2 생성됨, 3 덮어씀입니다.
- `readBytes`, `writeBytes`는 이 레코드 동안의 값이며 named pipe로 주고받은
  데이터를 포함합니다. `writeBytes`는 서버 안에서 파일로 복사된 데이터도 포함합니다.
- `deleted`는 열 때 지정한 delete-on-close를 포함합니다.
- `continued`는 새로 열린 파일이나 새 로그온을 시작하는 레코드가 아니라는
  뜻입니다. 파일의 경우 센서가 열기를 보지 못했거나 더 이상 기억하지 못할 때,
  또는 끊긴 연결 이후 파일을 재개하는 열기가 수락되었을 때도 true입니다.
  같은 열린 파일의 후속 레코드도 true입니다. `fileSize`, `createOptions`,
  `fileAttributes`를 반복하고, `minWriteOffset`, `setFileSize`, `renameReplaces`와
  바이트 수는 해당 레코드만의 값입니다. 세션 설정에서는 새 성공 로그온이 아니라는
  뜻입니다. 거부된 세션 설정은 이 값과 관계없이 독립된 시도입니다.
- `previousSessionId`는 이 세션 설정이 대체하는 끊긴 세션의 ID입니다.
- `serverGuid`는 16바이트를 순서대로 나타낸 소문자 16진수 32자리입니다.

JSON 내보내기는 `fid`와 `server_guid`를 GraphQL과 같은 텍스트로, 나머지 정수를
숫자로 기록합니다.

열린 파일 하나에 여러 레코드가 있을 수 있고, 닫히기 전에 레코드가 나올 수 있습니다.
`duration`은 센서가 읽은 마지막 명령에서 끝나며, 건너뛴 쿼리 등은 늘리지 않습니다.
`createOptions`에 0x2000이 있으면 `fileName`은 `#` 뒤에 이름 대신 주어진 바이트를
패킷 순서의 소문자 16진수로 붙인 값입니다. 열기를 못 보았으면 `status`와
`createAction`은 4294967295이고, `fileSize`, `resourceType`, `createOptions`,
`fileAttributes`는 알 수 없다는 뜻의 0입니다. `readBytes`와 `writeBytes`는 성공한
서버 응답만 셉니다. 여러 번 이름을 바꾸면 `newFileName`은 마지막 새 이름입니다.
기존 파일 대체를 요청한 하드 링크도 이름 변경처럼 기록합니다.

| 필드 | 타입 | 의미와 알 수 없을 때의 값 |
| --- | --- | --- |
| `minWriteOffset` | `StringNumberU64!` | 이 레코드에서 수락된 요청이 쓴 최저 파일 오프셋. 알 수 없거나 없으면 18446744073709551615 <!-- markdownlint-disable-line MD013 --> |
| `setFileSize` | `StringNumberU64!` | 이 레코드에서 수락된 요청이 설정한 최소 파일 길이. 알 수 없거나 없으면 18446744073709551615 <!-- markdownlint-disable-line MD013 --> |
| `renameReplaces` | `Boolean!` | 수락된 이름 변경이 새 이름의 기존 파일 대체를 요청했는지 여부. 알 수 없거나 없으면 false <!-- markdownlint-disable-line MD013 --> |
| `createOptions` | `StringNumberU32!` | 열기에서 요청한 옵션. 알 수 없으면 0 |
| `fileAttributes` | `StringNumberU32!` | 열기 응답이 보고한 디렉터리 등의 파일 속성. 알 수 없으면 0 |
| `serverFlags` | `StringNumberU32!` | 세션 설정 응답의 SessionFlags 또는 트리 연결 응답의 ShareFlags. 그 밖에는 0. 알 수 없으면 0이며 실제 값이기도 함 <!-- markdownlint-disable-line MD013 --> |

- `minWriteOffset`은 서버 내부에서 파일로 복사하기, 범위를 0으로 채우기, 블록
  복제를 포함하고 append 요청은 제외합니다. 열기를 알고 있을 때 이 값이
  `fileSize`보다 작으면 기존 내용을 덮어썼다는 뜻입니다.
- `setFileSize`는 파일 끝을 설정하거나 파일을 줄이는 할당 크기를 설정한 경우를
  포함합니다.
- `renameReplaces`는 새 이름의 파일이 실제로 존재했는지는 나타내지 않습니다.
- `createOptions`에는 디렉터리, 닫을 때 삭제, 백업 의도, 파일 ID로 열기 등이
  포함됩니다.
- `serverFlags`는 세션 설정이면 응답의 `SessionFlags`(게스트, 익명, 암호화 필수),
  트리 연결이면 응답의 `ShareFlags`입니다.

SMB1과 암호화 트래픽은 여섯 필드가 모두 알 수 없을 때의 값입니다. JSON은 기존 키 뒤,
수집 지점 세 키 앞에 `min_write_offset`, `set_file_size`, `rename_replaces`,
`create_options`, `file_attributes`, `server_flags`를 순서대로 둡니다. 숫자는 JSON
숫자이고 `rename_replaces`는 불리언입니다. CSV와 publish 범위 응답의 행은
정확히 giganto-client 0.44.0이 쓰는 열을 가집니다.

### DCE/RPC

SMB 파이프 안에서는 연결마다가 아니라 열린 파이프마다 하나 이상의 레코드가
있습니다. 후속 레코드는 수락된 컨텍스트와 응답을 못 본 컨텍스트를 반복합니다.
응답을 못 본 컨텍스트는 TCP에서도 `acceptance`가 0, `transferSyntax`가 모두 0입니다.
컨텍스트 ID는 한 파이프 안에서만 유효합니다. `request`의 연산은 반복하지 않습니다.
`startTime`과 `duration`은 레코드의 첫 DCE/RPC 메시지부터 마지막 메시지까지입니다.
주소와 포트는 SMB 연결의 것이며 패킷 수와 바이트 수는 0입니다. 따라서 프레임
바이트 조건의 `min`이 0보다 크면 이 레코드는 빠집니다.

| 필드 | 타입 | 의미와 알 수 없을 때의 값 |
| --- | --- | --- |
| `pipe` | `String!` | 열기 요청의 SMB named pipe 이름. 호스트 이름을 포함할 수 있음. 알 수 없거나 열기를 못 보았으면 빈 문자열 <!-- markdownlint-disable-line MD013 --> |
| `sessionId` | `StringNumberU64!` | 파이프를 연 SMB 세션. SmbRawEvent와 같음. 알 수 없으면 0 |
| `fid` | `String!` | 파이프의 SMB2 파일 ID. 알 수 없으면 모두 0 |
| `serverGuid` | `String!` | SMB 서버 GUID. SmbRawEvent와 같음. 알 수 없거나 협상을 못 보았으면 모두 0 <!-- markdownlint-disable-line MD013 --> |

`fid`가 모두 0인 값이 아니면 `pipe`가 비어 있어도 파이프 안의 레코드입니다.

직접 TCP이면 `startTime`은 세션 시작 시각이고, `duration`은 그 시각부터 연결의
마지막 패킷까지의 나노초 단위 시간입니다. 새 필드 네 개는 모두 빈 문자열 또는
0입니다. `fid`와 `serverGuid`는 패킷
순서의 소문자 16진수 32자리입니다. JSON은 기존 키 뒤, 수집 지점 세 키 앞에
`pipe`, `session_id`, `fid`, `server_guid`를 순서대로 둡니다. `session_id`는 JSON
숫자이며 ID는 GraphQL과 같은 텍스트입니다. CSV와 publish 범위 응답의 행은
정확히 giganto-client 0.44.0이 쓰는 열을 가집니다.

### CSV의 FTP 명령 목록

`commands` 열은 명령들을 `,`로 연결합니다. 각 명령은 괄호로 묶이며 `time`,
`file_sha256`, `user`로 끝나는 13개 요소를 가집니다.

```text
(command,reply_code,reply_msg,data_passive,data_orig_addr,data_resp_addr,data_resp_port,file,file_size,file_id,time,file_sha256,user)
```

`reply_msg`, `file`, `user`에서 `%`는 `%25`, `,`는 `%2C`, `(`는 `%28`, `)`는
`%29`로 기록합니다. 다른 요소는 이스케이프하지 않으며 빈 문자열은 `-`입니다. 열을
읽으려면 바깥 괄호를 제거하고 `),(`로 나눈 뒤 각 명령을 `,`로 나누고, 마지막에
이스케이프를 한 번에 되돌립니다. GraphQL과 JSON은 원래 값을 제공합니다.

### CSV의 FTP 로그인 시도

`logins` 열은 시도들을 `,`로 연결하며, 각 시도는 `(time,user,reply_code)`입니다. 빈
목록은 `-`입니다. `time`은 명령의 시각과 같은 형식입니다. `user`와 `reply_code`는
명령의 `user`처럼 이스케이프하며, 열을 읽는 방법도 같습니다. 두 값의 탭과 줄바꿈은
공백으로 바뀝니다. 그 뒤의 `omitted_logins` 열은 숫자입니다.

## 통계 내보내기

`statistics` 프로토콜의 내보내기는 `stats`의 합계를 수집 채널별로 나눈
`channels`로 끝납니다. 이 값을 합계에 더해서는 안 됩니다.

JSON에서 `channels`는 `input_port`, `channel_vlan`, `counts`를 가진 객체의
배열입니다. 각 count는 `kind`, `events`, `packets`, `bytes`를 가집니다.

```json
[
  {
    "input_port": "0000:3b:00.0",
    "channel_vlan": 100,
    "counts": [{ "kind": "Conn", "events": 7, "packets": 100, "bytes": 1024 }]
  }
]
```

태그가 없는 채널은 `channel_vlan`이 `null`인 항목입니다. 빈 목록은 합계를 채널별로
나누지 않았다는 뜻이며 JSON에서는 `[]`입니다. CSV에서 `channels`는 마지막 열이며
같은 JSON 배열을 담고, 비어 있으면 `-`입니다. GraphQL의 `statistics` 조회는 아래의
"수집 채널의 트래픽"을 요청받을 때만 이 값을 읽습니다.

## 수집 채널의 트래픽

`statistics` 조회에 `channels`를 지정하면 나열한 수집 채널의 트래픽만 반환합니다.
값은 통계 레코드의 `stats`가 아니라 `channels`에서 가져옵니다.

```graphql
{
  statistics(
    sensors: ["sensor-1", "sensor-2"]
    time: { start: "2026-12-20T00:00:00Z", end: "2026-12-27T00:00:00Z" }
    channels: [
      { sensor: "sensor-1", inputPort: "0000:3b:00.0", channelVlan: 100 }
      { sensor: "sensor-2", inputPort: "0000:3b:00.0" }
    ]
  ) {
    sensor
    stats {
      timestamp
      undivided
      detail { protocol bps pps eps count size }
    }
  }
}
```

`channels`가 `null`이거나 생략되면 `stats`의 합계를 반환하며, 아래의 규칙과 값의
의미는 적용되지 않습니다.

- `inputPort`와 `channelVlan`이 모두 같아야 채널이 일치합니다. `channelVlan`이
  `null`이거나 생략되면 모든 채널이 아니라 채널 태그가 없음을 뜻합니다.
- 4095도 다른 값과 똑같이 다룹니다. 센서는 한 포트에서 하나씩 세지 않는 채널들을
  4095에 모으므로, 이 채널들은 4095를 나열할 때만 포함됩니다.
- 센서마다 나열한 채널의 수를 더하며, 같은 시각의 레코드가 있는 모든 코어를
  합칩니다. 두 번 나열한 채널은 한 번만 셉니다. 결과는 센서별로 나뉘며, 센서끼리는
  더하지 않습니다.
- `sensors`에 있는 센서만 읽으며, 다른 센서의 항목은 아무 영향이 없습니다.
  `sensors`에 있지만 나열한 채널이 없는 센서는 `stats`가 비어 있습니다. 따라서 빈
  목록을 지정하면 모든 센서의 `stats`가 비어 있습니다.
- `protocols`는 `channels`가 없을 때와 같이 종류를 제한합니다. 한 세션이 `Conn`과
  `Http` 양쪽에 세어질 수 있으므로 종류끼리는 더하지 않습니다.
- `time`에는 `start`와 `end`가 모두 필요하며, 둘의 간격은 최대 7일입니다. 그렇지
  않으면 이 규칙을 알리는 오류로 조회를 거부합니다. `time`이 없으면 센서마다 가장
  최근 시각만 반환합니다. 이 시각은 나열한 채널에 트래픽이 있었는지와 관계없이
  센서의 가장 최근 레코드의 시각입니다.

종류 `Statistics`는 채널에서 받은 모든 패킷을 나타냅니다. 다른 종류는 만들어진
레코드의 수와 그 레코드가 포함하는 패킷과 바이트를 셉니다.

| 필드 | `Statistics` | 다른 모든 종류 |
| --- | --- | --- |
| `bps` | 초당 비트 수 | 초당 비트 수 |
| `pps` | 초당 패킷 수 | 초당 패킷 수 |
| `eps` | 0 | 초당 레코드 수 |
| `count` | 패킷 수 | 레코드 수 |
| `size` | 바이트 수 | 바이트 수 |

초당 값은 레코드의 수집 기간(보통 10분) 동안의 평균입니다. 센서가 기간을 0으로
보고하면 기간을 알 수 없다는 뜻이며, 기간으로 계산하는 값은 `null`입니다.

세션은 레코드가 만들어질 때 셉니다. 따라서 긴 세션의 트래픽은 모두 세션이 끝난
10분에 포함되며, `Statistics`가 아닌 종류의 초당 값은 그 시각에 채널에 실제로 흐른
양보다 훨씬 클 수 있습니다.

나열한 채널이 있는 센서는 레코드가 있는 모든 시각의 항목을 `stats`에 가집니다.
`detail`에는 수가 없는 종류가 빠지며, 나열한 채널에 트래픽이 없었으면 비어 있습니다.
항목이 없는 시각은 레코드가 없는 시각입니다.

그 시각의 레코드 중에 트래픽이 있는데도 채널별로 나누지 않은 것이 있으면
`undivided`가 `true`입니다. 그 레코드의 트래픽은 `detail`에 없으므로, 나열한 채널의
트래픽이 `detail`에서 빠졌을 수 있습니다. 트래픽이 전혀 없는 레코드는 `undivided`에
영향을 주지 않으며, `protocols`도 `undivided`에 영향을 주지 않습니다. `channels`가
없으면 `undivided`는 항상 `false`입니다.

## DNS, DHCP, RADIUS 레코드

`dnsRawEvents`, `dhcpRawEvents`, `radiusRawEvents`에 `NetworkFilter`를
전달해 조회합니다. `networkRawEvents`와 클러스터 피어에서도 같은 필드를 제공합니다.

`DnsRawEvent`는 `adFlag`, `cdFlag`와 DNS 메시지의 각 section에 대응하는
`answers`, `authorities`, `additionals` 목록을 제공합니다.
각 `DnsResourceRecord`는 `name`, 숫자인 `rtype`과 `class`, 십진수 문자열인
`ttl`, 클라이언트의 레코드 값 텍스트인 `data`를 포함합니다.
기존 최상위 `answer`, `ttl` 필드는 제거되었습니다.

`edns`가 없으면 `null`입니다. 값이 있으면 `DnsEdns`는 숫자인
`udpPayloadSize`, `extendedRcode`, `version`, 불리언 `dnssecOk`와
`options`를 포함합니다. 각 `DnsEdnsOption`은 숫자인 `code`와 바이트 값
배열인 `data`를 포함합니다. OPT 의사 레코드는 `edns`에만 있으며
`additionals`에는 없습니다. 빈 section과 옵션 목록은 `[]`입니다.

`DhcpRawEvent`에는 숫자인 `op`, `htype`, `hops`, `flags`, 서버 이름
`sname`, 부팅 파일 이름 `file`, 숫자인 `ipTtl`이 추가됩니다.
IP TTL을 알 수 없으면 `null`입니다. `RadiusRawEvent`에는 십진수 문자열인
`acctStatusType`(속성 40), 주소 문자열인 `framedIp`(8), 바이트 배열인
`callingStationId`(31), `calledStationId`(30), `nasPortId`(87),
`acctSessionId`(44)가 추가됩니다.

내보내기 프로토콜은 `dns`, `dhcp`, `radius`입니다. JSON의 새 필드명은
snake_case이며, TTL과 accounting status는 숫자, 바이트는 숫자 배열입니다.
EDNS 또는 IP TTL이 없으면 명시적인 `null`입니다. DNS 레코드의 `data`는
GraphQL의 텍스트 대신 클라이언트의 외부 태그 JSON 형식을 유지합니다.
예를 들면 `{"Address":"192.0.2.1"}` 또는 `{"Raw":[0,255]}`입니다.
CSV는 탭으로 구분하며 클라이언트의 레코드 텍스트 형식을 사용합니다.

이 레코드 본문은 giganto-client 0.39.0 이상을 요구합니다. 수집 지점과 DHCP,
RADIUS의 추가 필드는 앞의 네트워크 레코드 절에서 설명합니다.

## ARP 프레임

`arpRawEvents`에 `NetworkFilter`를 전달해 ARP 프레임을 페이지 단위로 조회하거나,
`searchArpRawEvents`에 `SearchFilter`를 전달해 조건에 맞는 저장 시각을 찾습니다.
`networkRawEvents`의 시각순 유니온에도 `ArpRawEvent`가 포함됩니다.
클러스터 피어로 전달된 조회에서도 같은 필드를 사용할 수 있습니다.

`ArpRawEvent`는 `time`, `startTime`, `op`, `senderMac`, `senderIp`,
`targetMac`, `targetIp`, `ethSrcMac`, `ethDstMac`, `gratuitous`와 수집 지점인
`inputPort`, `channelVlan`, `vlan`을 제공합니다.
MAC 주소는 `aa:bb:cc:dd:ee:ff`처럼 콜론으로 구분한 소문자 문자열입니다.
VLAN 또는 Ethernet MAC이 없으면 `null`입니다. `vlan`은 수집 지점에서 가져온 원래
네트워크의 VLAN ID이며, 채널 태그인 `channelVlan`과 다릅니다.
요청(`1`)과 응답(`2`) 이외의 연산 값도 보존됩니다.
출발지 주소 필터는 `senderIp`에, 목적지 주소 필터는 `targetIp`에 적용됩니다.
ARP에는 포트가 없으므로 포트 필터를 지정하면 모든 ARP 프레임이 제외됩니다.

`time`, 시간 범위, 커서, 병합 순서는 저장 키의 시각을 사용합니다.
`startTime`은 생산자가 제공한 프레임 수신 시각입니다. 같은 센서의 서로 다른 프레임이
시각을 공유하면 수신 시각을 변경하지 않고 저장 키를 다음 빈 나노초로 이동합니다.
같은 시각에 바이트가 동일한 프레임은 한 번만 저장합니다.

내보내기는 `protocol: "arp"`와 `exportType: "json"` 또는
`exportType: "csv"`를 지정합니다. `csv`는 저장 시각, 센서, 클라이언트 레코드의
열두 열(자체 필드 아홉 개와 수집 지점 세 개)을 탭으로 구분하며, 없는 선택 값은
`-`로 표시합니다. 두 형식 모두 `vlan`이 마지막입니다.
JSON의 페이로드 필드명은 snake_case이고, MAC은 콜론으로 구분한 문자열이며,
없는 값은 명시적인 `null`입니다. 두 형식 모두 시각 메타데이터는 저장 키를 사용하고,
페이로드는 원래 수신 시각을 유지합니다. JSON의 `start_time`은 나노초 단위 정수이고,
TSV에서는 클라이언트의 날짜와 시각 형식으로 표시합니다.

## TCP SYN 지문과 DHCPv6 메시지

`NetworkFilter`를 사용하는 `tcpSynRawEvents`, `dhcpv6RawEvents`로 페이지
조회하고, `SearchFilter`를 사용하는 `searchTcpSynRawEvents`,
`searchDhcpv6RawEvents`로 일치하는 저장 시각을 찾습니다. `networkRawEvents`의
합집합에는 `TcpSynRawEvent`, `Dhcpv6RawEvent`가 시각 순서로 포함되며 클러스터
피어에서도 같은 필드와 값을 제공합니다. 커서는 같은 시각의 이벤트도 구분하므로
`after` 또는 `before`에 그대로 전달합니다. 두 종류 모두 주소·포트 필터를
`origAddr`, `respAddr`, `origPort`, `respPort`에 적용합니다.

공통 필드는 `time`, `origAddr`, `origPort`, `respAddr`, `respPort`, `startTime`,
`ethSrcMac`입니다. 범위·커서·정렬에는 저장 키의 시각인 `time`을 사용합니다.
충돌로 키를 다음 빈 나노초로 옮겨도 센서의 패킷 시각인 `startTime`은 유지하고
동일한 재전송은 중복으로 처리합니다. MAC은 소문자 콜론 구분 문자열이며 없으면
`null`입니다. 주소는 문자열, `u8`·`u16`은 `Int`, `u32`는 `StringNumberU32`,
시각은 `DateTime`, 바이트 벡터는 `Int` 배열입니다.

`TcpSynRawEvent`는 TCP 흐름의 첫 패킷이 ACK 없는 SYN일 때 생성합니다.
센서, 5-tuple, `startTime`으로 연결 레코드와 결합합니다. 두 종류가 모두 가진 수집
지점 외의 나머지 필드는
`ethDstMac`, `ipTtl`(IPv4 TTL 또는 IPv6 hop limit), `df`(IPv6에서는 false),
`tcpFlags`, `window`, nullable `windowScale`·`mss`, `options`입니다.
`options`는 NOP와 EOL을 포함한 TCP 옵션 종류 번호를 원래 순서로 담습니다.

`Dhcpv6RawEvent`는 IPv6가 활성화된 센서만 생성합니다. 나머지 필드는
`relays`(가장 바깥 계층부터), `msgType`, `transactionId`, `clientDuid`,
`serverDuid`, `iaNa`, `iaPd`, nullable `status`, `options`입니다. `relays` 뒤의
필드는 가장 안쪽 메시지를 설명합니다. 중첩 객체는 다음과 같습니다.

- `Dhcpv6Relay`: `msgType`, `hopCount`, `linkAddr`, `peerAddr`, `options`.
- `Dhcpv6Ia`: `iaid`, `t1`, `t2`, `addresses`, `status`, `options`.
- `Dhcpv6Address`: `addr`, `preferredLifetime`, `validLifetime`, `status`, `options`.
- `Dhcpv6IaPd`: `iaid`, `t1`, `t2`, `prefixes`, `status`, `options`.
- `Dhcpv6Prefix`: `prefix`, `prefixLen`, `preferredLifetime`, `validLifetime`,
  `status`, `options`.
- `Dhcpv6Status`: `code`, `message`.
- `Dhcpv6Option`: `code`, `data`(원시 바이트).

메시지·IA_NA·IAADDR·IA_PD·IAPREFIX의 각 범위는 첫 Status Code를 nullable
`status`에, 나머지 옵션을 자체 `options`에 보관합니다. 추가 Status Code와
파싱하기에 짧은 IA 옵션은 해당 옵션을 포함한 범위의 `options`에 원시 값으로
남기며 다른 범위로 옮기지 않습니다. 모든 목록은 null이 아니며 비어 있을 수 있습니다.

내보내기는 `protocol: "tcp syn"` 또는 `protocol: "dhcpv6"`를 지정합니다.
`exportType: "json"`은 `time`, `sensor` 다음에 클라이언트 레코드의 모든 필드를
원래 순서의 snake_case 이름으로 기록합니다. MAC은 콜론 구분 문자열 또는
`null`, 선택 값은 `null`, 바이트는 숫자 배열이며 중첩 값은 클라이언트의 serde
JSON 표현을 사용합니다. `exportType: "csv"`는 저장 시각과 센서 다음에
클라이언트의 텍스트 표현을 탭으로 구분하여 기록하며 DHCPv6 중첩 값은 JSON
열로 유지합니다. 통계 프로토콜 이름은 `tcp_syn`, `dhcpv6`입니다.

## mDNS와 LLMNR 메시지

`NetworkFilter`를 사용하는 `mdnsRawEvents`, `llmnrRawEvents`로 페이지 조회하고,
`SearchFilter`를 사용하는 `searchMdnsRawEvents`, `searchLlmnrRawEvents`로
일치하는 저장 시각을 찾습니다. 클러스터 피어도 같은 필드와 값을 제공합니다.
`networkRawEvents` 합집합에는 `Dhcpv6RawEvent` 다음에 `MdnsRawEvent`,
`LlmnrRawEvent`가 추가됩니다. 저장 시각, 종류 번호 순으로 정렬하며 기존 번호는
유지하고 mDNS는 23, LLMNR은 24를 사용합니다. 합집합 커서는
`base64(storage key):kind number` 형식이며 정방향·역방향 페이지 모두 같은 전체
순서를 따르고 페이지 안의 간선은 오름차순입니다. 종류 번호가 없는 예전 커서도
허용합니다. 종류별 조회는 저장 키의 base64 커서를 사용합니다.
커서는 `after` 또는 `before`에 그대로 전달합니다.

레코드 하나는 메시지 하나이며 질의, 응답, 자발적 공지는 각각 별도 레코드입니다.
IPv6 메시지는 IPv6가 활성화된 센서에서만 나타납니다. 주소·포트 필터는 송신자의
`origAddr`, `origPort`와 수신자의 `respAddr`, `respPort`에 적용합니다.
수신자는 멀티캐스트 그룹 주소일 수 있습니다.

두 객체의 필드는 다음 순서이며, 그 뒤에 수집 지점이 옵니다.

| 필드 | 타입과 의미 |
| --- | --- |
| `time` | `DateTime!`, 범위와 정렬에 사용하는 저장 키 시각 |
| `origAddr`, `origPort` | `String!`, `Int!`, 패킷 송신 주소와 포트 |
| `respAddr`, `respPort` | `String!`, `Int!`, 패킷 수신 주소와 포트 |
| `startTime` | `DateTime!`, 충돌로 키를 옮겨도 유지하는 센서 패킷 시각 |
| `ethSrcMac` | nullable 소문자 콜론 구분 MAC 문자열 |
| `transId` | `Int!`, 헤더 트랜잭션 식별자 |
| `flags` | `Int!`, 수신한 그대로의 헤더 플래그 워드 |
| `questions` | `[DnsQuestion!]!`, 원래 순서의 질문 |
| `answers`, `authorities`, `additionals` | `[DnsResourceRecord!]!`, DNS의 세 섹션 |
| `edns` | nullable `DnsEdns`, `additionals`에 중복되지 않는 OPT 의사 레코드 |

`DnsQuestion`은 `name: String!`, `qtype: Int!`, `qclass: Int!`를 제공합니다.
질문의 `qclass`와 리소스 레코드의 `class`는 mDNS의 유니캐스트 응답(QU)과
캐시 플러시 비트(0x8000)를 원래 값 그대로 유지합니다. `flags`는 mDNS에서
QR·opcode·AA·TC·rcode, LLMNR에서 QR·opcode·C·TC·T·rcode를 보존합니다.
모든 목록은 비어 있을 수 있습니다. `DnsResourceRecord`, `DnsEdns`,
`DnsEdnsOption`은 DNS와 공유하며 필드는 앞의 DNS 절을 참고합니다. 레코드의 `data`는 클라이언트의 Display 텍스트입니다.

내보내기 프로토콜은 주소 필터를 지원하는 `mdns`, `llmnr`입니다.
JSON은 `time`, `sensor` 다음에 레코드 필드를 원래 순서의 snake_case 이름으로
기록합니다. `eth_src_mac`은 소문자 콜론 구분 문자열 또는 `null`이며, 없는
`edns`는 `null`입니다. 질문·레코드 섹션·EDNS는 DNS 내보내기처럼 클라이언트의
기본 serde 표현을 사용합니다. `exportType: "csv"`는 저장 시각과 센서 다음에
클라이언트의 텍스트 표현을 탭으로 구분하여 기록합니다.
통계 이름은 `mdns`, `llmnr`이며 보존 기간 정리와 센서 고객 데이터 삭제도
두 저장소에 적용합니다.

## NBNS와 SSDP 메시지

`NetworkFilter`를 사용하는 `nbnsRawEvents`, `ssdpRawEvents`로 페이지 조회하고,
`SearchFilter`를 사용하는 `searchNbnsRawEvents`, `searchSsdpRawEvents`로
일치하는 저장 시각을 찾습니다. 클러스터 릴레이도 같은 필드와 값을 반환합니다.
`networkRawEvents` 합집합은 `LlmnrRawEvent` 다음에 `NbnsRawEvent`,
`SsdpRawEvent`를 추가합니다. 기존 번호는 유지하며 NBNS는 25, SSDP는 26입니다.
합집합 커서는 `base64(storage key):kind number`이고 저장 시각, 종류 번호 순으로
정렬합니다. 정방향·역방향 모두 같은 순서를 따르며 페이지 안의 간선은 오름차순입니다.
종류 번호가 없는 예전 커서도 허용합니다. 종류별 조회는 저장 키의 base64 커서를
사용합니다. 커서는 `after` 또는 `before`에 그대로 전달합니다.

레코드 하나는 메시지 하나이며 응답과 질의는 별도 레코드입니다. NBNS(UDP 137)는
브로드캐스트 이름 질의, 유니캐스트 응답, 노드 상태(NBSTAT) 질의와 응답을 포함합니다.
SSDP(UDP 1900)는 `NOTIFY`, `M-SEARCH`, `HTTP/1.1 200 OK` 응답을 포함합니다.
IPv6 SSDP는 IPv6가 활성화된 센서에서만 나타나며 `LOCATION`의 장치 설명은 가져오지
않습니다. 주소·포트 필터는 송신자의 `origAddr`, `origPort`와 수신자의 `respAddr`,
`respPort`에 적용합니다. 수신 주소는 브로드캐스트나 멀티캐스트일 수 있습니다.

두 객체는 다음 공통 필드로 시작합니다.

| 필드 | 타입과 의미 |
| --- | --- |
| `time` | `DateTime!`, 범위·커서·정렬에 사용하는 저장 키 시각 |
| `origAddr`, `origPort` | `String!`, `Int!`, 송신 주소와 포트 |
| `respAddr`, `respPort` | `String!`, `Int!`, 수신 주소와 포트 |
| `startTime` | `DateTime!`, 충돌로 키를 옮겨도 유지하는 패킷 시각 |
| `ethSrcMac` | nullable 소문자 콜론 구분 이더넷 송신 MAC 문자열 |

`NbnsRawEvent`의 나머지 필드는 다음과 같습니다.

| 필드 | 타입과 의미 |
| --- | --- |
| `transId` | `Int!`, 트랜잭션 식별자 |
| `flags` | `Int!`, 수신한 opcode·NM_FLAGS(B 포함)·rcode를 담은 워드 |
| `questions` | `[NbnsQuestion!]!`, 메시지 순서의 질문 |
| `answers`, `authorities`, `additionals` | `[NbnsResourceRecord!]!` 섹션 |

`NbnsQuestion`에는 `name: String!`, `suffix: Int!`, `scope: String!`,
`qtype: Int!`, `qclass: Int!`가 있습니다. `name`은 첫 단계 디코딩을 거친 15바이트
이름에서 뒤쪽 공백을 제거한 값입니다. 첫 라벨이 32바이트가 아니거나 `A`–`P` 밖의
바이트를 포함하면 `name`에는 라벨의 원시 바이트를 손실 허용 UTF-8(lossy UTF-8)로
디코딩한 값이 들어가고 `suffix`는 0입니다. `suffix`는 디코딩한 16번째 바이트입니다.
첫 라벨이 32바이트가 아니거나 `A`–`P` 밖의 바이트를 포함하면 `suffix`는 0이고
`name`에는 라벨의 원시 바이트를 lossy UTF-8로 디코딩한 값이 들어갑니다.
`scope`는 NetBIOS 범위 식별자이며 질문 타입과 클래스는 원래 값을 유지합니다.

`NbnsResourceRecord`에는 `name: String!`, `suffix: Int!`, `scope: String!`,
`rtype: Int!`, `class: Int!`, `ttl: StringNumberU32!`(초),
`data: NbnsRecordData!`가 있습니다. `name`은 첫 단계 디코딩을 거친 15바이트 이름에서
뒤쪽 공백을 제거한 값입니다. 첫 라벨이 32바이트가 아니거나 `A`–`P` 밖의 바이트를
포함하면 `name`에는 라벨의 원시 바이트를 lossy UTF-8로 디코딩한 값이 들어가고
`suffix`는 0입니다. `suffix`는 디코딩한 16번째 바이트이며 첫 라벨이 32바이트가
아니거나 `A`–`P` 밖의 바이트를 포함하면 0이고 `name`에는 라벨의 원시 바이트를
lossy UTF-8로 디코딩한 값이 들어갑니다. `rtype`과 `class`는 원래 값을 유지합니다.
`NbnsRecordData`는 다음 타입의 합집합입니다.

| 타입 | 필드와 의미 |
| --- | --- |
| `NbnsNbData` | `addresses: [NbAddress!]!`, NB 주소 항목 |
| `NbAddress` | `flags: Int!`, 주소 플래그; `addr: String!`, IPv4 주소 |
| `NbnsNbstatData` | `names: [NbstatName!]!`, `unitId: String!` |
| 노드 상태 바이트 | `NbnsNbstatData`의 `statistics: [Int!]!` |
| `NbstatName` | `name: String!`, 뒤 공백을 제거한 15바이트 이름 |
| 이름 접미사와 플래그 | `NbstatName`의 `suffix: Int!`(16번째 바이트), `flags: Int!` |
| `NbnsRawData` | `data: [Int!]!`, 파싱하지 못한 레코드 데이터 |

`unitId`는 노드 상태 응답이 보고한 유닛 ID(MAC)를 소문자 콜론 구분 문자열로 표현한
값이고 `statistics`는 응답의 나머지 원시 바이트입니다. 파싱하지 못한 입력을 원시
바이트로 보존하는 규칙의 예외는 위의 디코딩 불가능한 이름 규칙입니다. 해당 라벨은
lossy UTF-8 이름과 0인 suffix로 보존합니다.

`SsdpRawEvent`는 수신한 첫 줄인 `startLine: String!`과
`headers: [SsdpHeader!]!`를 추가합니다. `SsdpHeader`는 `name: String!`,
`value: String!`를 갖습니다. 헤더는 원래 순서·반복 이름·이름 대소문자를 유지하며
별도 필드로 추출하지 않습니다. 모든 목록은 비어 있을 수 있고 바이트 벡터는
`[Int!]!`입니다. 두 객체 모두 마지막에 수집 지점이 옵니다.

내보내기 프로토콜은 주소 필터를 지원하는 `nbns`, `ssdp`입니다. JSON은 `time`,
`sensor` 다음에 레코드 필드를 원래 순서의 snake_case 이름으로 기록합니다.
`eth_src_mac`은 소문자 콜론 구분 문자열 또는 `null`입니다. 질문·레코드 섹션·헤더는
클라이언트의 기본 serde 표현을 사용합니다. NBNS의 `data`는 외부 태그 형식이며
바이트 벡터와 `unit_id`는 숫자 배열입니다. 빈 목록은 JSON에서 `[]`, 텍스트에서
`-`입니다. `exportType: "csv"`는 저장 시각·센서·클라이언트의 텍스트 표현을 탭으로
구분한 TSV를 기록합니다. 통계 이름은 `nbns`, `ssdp`이며 보존 기간 정리와 센서 고객
데이터 삭제도 두 저장소에 적용합니다.

## IPv6 이웃 탐색 패킷

`NetworkFilter`를 사용하는 `ndpRawEvents`로 페이지 조회하고, `SearchFilter`를
사용하는 `searchNdpRawEvents`로 일치하는 저장 시각을 찾습니다. 클러스터 피어도
같은 필드와 값을 반환합니다. `networkRawEvents` 합집합은 마지막 멤버로
`NdpRawEvent`를 포함하며 종류 번호는 27입니다. 기존 번호는 유지합니다. 합집합
커서는 `base64(storage key):kind number`이고 저장 시각, 종류 번호 순으로
정렬합니다. 정방향·역방향 모두 같은 순서를 따르며 페이지 안의 간선은
오름차순입니다. `ndpRawEvents`는 저장 키의 base64 커서를 사용합니다. 커서는
`after` 또는 `before`에 그대로 전달합니다.

레코드 하나는 패킷 하나이며, 라우터 요청(RS), 라우터 광고(RA), 이웃 요청(NS),
이웃 광고(NA), 리다이렉트 중 하나입니다. 같은 센서의 서로 다른 패킷이 시각을
공유하면 `startTime`을 유지한 채 다음 빈 나노초에 저장하고, 바이트가 동일한
반복은 한 번만 저장합니다.

`NdpRawEvent`의 필드는 다음 순서이며, 그 뒤에 수집 지점이 옵니다.

| 필드 | 타입과 의미 |
| --- | --- |
| `time` | `DateTime!`, 범위·커서·정렬에 사용하는 저장 키 시각 |
| `origAddr`, `respAddr` | `String!`, 패킷 송신 주소와 수신 주소 |
| `startTime` | `DateTime!`, 충돌로 키를 옮겨도 유지하는 패킷 시각 |
| `ethSrcMac`, `ethDstMac` | `String`, 이더넷 헤더가 없으면 `null` |
| `icmpType` | `Int!`, 133 RS, 134 RA, 135 NS, 136 NA, 137 리다이렉트 |
| `icmpCode` | `Int!`, ICMPv6 코드 |
| `hopLimit` | `Int!`, IPv6 헤더의 홉 제한 |
| `targetAddr` | `String`, NS·NA·리다이렉트의 대상 주소, 그 외에는 `null` |
| `linkAddr` | `String`, 링크 계층 주소 옵션의 MAC 주소, 없으면 `null` |
| `flags` | `Int!`, NA 또는 RA의 플래그 바이트, 그 외에는 0 |
| `routerLifetime` | `Int`, RA의 라우터 수명(초), 그 외에는 `null` |
| `prefixes` | `[NdpPrefix!]!`, RA의 프리픽스 정보 옵션 |
| `dnsServers` | `[String!]!`, RA의 재귀 DNS 서버(RDNSS) |
| `mtu` | `StringNumberU32`, RA의 MTU 옵션, 없으면 `null` |

- `respAddr`는 멀티캐스트 주소인 경우가 많습니다.
- `linkAddr`는 송신 또는 대상 링크 계층 주소 옵션의 값입니다. MAC 주소는 소문자
  콜론 구분 문자열입니다.
- `hopLimit`이 255가 아니면 링크 밖에서 위조한 패킷입니다.
- `flags`는 시프트하지 않은 패킷의 바이트 그대로이며, NA의 R(0x80)·S(0x40)·
  O(0x20), RA의 M(0x80)·O(0x40)입니다.
- `NdpPrefix`는 `prefix: String!`, `length: Int!`, `flags: Int!`(패킷의 바이트
  그대로)와 초 단위의 `validLifetime`, `preferredLifetime`(모두
  `StringNumberU32!`)을 갖습니다.

주소 필터는 `origAddr`와 `respAddr`에 적용하며 `targetAddr`에는 적용하지
않습니다. 이웃 탐색에는 포트가 없으므로 포트 필터를 지정하면 모든 레코드가
제외됩니다.

내보내기 프로토콜은 주소 필터를 지원하는 `ndp`입니다. JSON은 `time`, `sensor`
다음에 레코드 필드를 원래 순서의 snake_case 이름으로 기록합니다. `mtu`와
프리픽스 수명을 포함한 정수는 숫자이고, `start_time`은 나노초 단위 정수이며,
주소는 GraphQL과 같은 텍스트입니다. `prefixes`는 `prefix`, `length`, `flags`,
`valid_lifetime`, `preferred_lifetime` 키를 가진 객체의 배열입니다. 없는 값은
`null`, 빈 목록은 `[]`입니다. `exportType: "csv"`는 저장 시각·센서·클라이언트의
텍스트 표현을 탭으로 구분한 TSV를 기록하며, 텍스트에서 `prefixes`는 JSON
배열이고 없는 값과 빈 목록은 `-`입니다. 통계 이름은 `ndp`이며 보존 기간 정리와
센서 고객 데이터 삭제도 이 저장소에 적용합니다.

## 엔드포인트 호스트 상태

엔드포인트 진입점은 senta-protocol 호스트 상태 종류 1300–1313을 스키마 버전
1로 수신하고, 열네 종류 모두 `endpoint host state`에 저장합니다.
엔드포인트 고객 데이터 삭제 시 이 레코드도 삭제합니다. 호스트 상태 디코더가
거부한 본문은 변환 실패 손실로 기록하며, 이후 정상 레코드는 계속 저장할 수
있습니다.

`endpointHostStateRawEvents`에 `EndpointHostStateFilter`를 전달해 조회합니다.
필수 `sensor`는 엔드포인트 ID이며, 저장 키 기준 `time`, senta 종류 번호
`kind`, `state`(`FULL`, `UNCHANGED`, `FAILED`)를 선택적으로 지정합니다.
`first`/`last`/`after`/`before` 페이지 처리와 클러스터 전달을 지원합니다.
종류와 상태 필터는 페이지 처리 전에 적용하며, 0–65535 밖의 종류는 일치하지
않습니다.

노드는 `time`, `kind`, `snapshot`, `state`, `part`, `parts`, `contentHash`,
`sameAs`, `partial`, `error { code message }`, `rows`, `endpoint`를 제공합니다.
`snapshot`과 `sameAs`는 십진수 문자열입니다. `rows`의 각 항목은 저장된 필드
순서와 값의 자료형을 유지하는 JSON 객체 문자열입니다. 행이 없으면 `[]`,
선택 값이 없으면 `null`을 반환합니다.

내보내기는 `protocol: "endpoint host state"`와 `exportType: "csv"` 또는
`"json"`을 사용합니다. 필터는 `sensorId`와 `time`만 허용합니다. CSV는 저장
시각, 센서, 스냅샷 정보와 엔드포인트 헤더를 탭으로 구분하며 행 내용은 넣지
않습니다. JSON은 snake_case 필드, 소문자 상태, 명시적 `null`과 엔드포인트
헤더 객체를 사용합니다. `rows`는 필드 순서와 중복 이름을 유지하는 JSON 객체
배열입니다.

`statistics` 쿼리는 `protocols: ["endpoint_host_state"]`를 허용하며,
프로토콜 필터가 없을 때도 `HostState` 집계를 포함합니다. 통계 레코드에 담긴
집계만 보고합니다. 현재 엔드포인트는 통계를 전송하지 않으며, 저장된 호스트
상태 스냅샷에서 집계를 만들지 않습니다.

Publish 소비자는 준지도 스트림에서 `RequestStreamRecord::EndpointHostState`를
구독하며 엔드포인트 ID 또는 모든 센서 값을 대상으로 지정할 수 있습니다.
시작 메시지 다음에는 새로 저장된 레코드만 전달하고 과거 레코드는 재생하지
않습니다. 알림에는 저장 키 시각, 엔드포인트 ID와 저장된 `HostState` 바이트가
포함되며, 엔드포인트에 수신 확인을 보내기 전에 채널에 넣습니다. 시각 충돌은
본문의 이벤트 시각을 유지한 채 저장 키를 1 ns씩 이동하여 처리합니다.
이 레코드 타입의 시계열 생성기 구독은 거부합니다.

Publish 범위 조회와 재조회는 종류 `endpoint_host_state`와 센서로 지정한
엔드포인트 ID를 사용하며, 클러스터 피어로도 전달합니다. `ReqRange`는
`[start, end)`에서 저장 키 순서로 최대 `count`개를 읽고, `RawData`는 정확한
저장 키 시각으로 다시 읽습니다. `MultiSourceRange`와 `RawDataWithStatus`는
각 소스의 상태도 반환합니다. 응답은 클라이언트의 `HostState` CSV 행 뒤에
모든 행을 담은 JSON 열을 붙인 형식입니다.

새 컬럼 패밀리는 저장 형식을 변경하므로 다음 릴리스는 마이너 버전을 올려야
합니다. 같은 마이너의 이전 릴리스는 이 데이터베이스를 열 수 없습니다.

엔드포인트 진입점은 다른 종류의 레코드도 실시간으로 전달합니다. 저장한 모든
레코드를 컬럼 패밀리에 해당하는 `RequestStreamRecord`로 준지도 구독자에게
전달합니다.

| 컬럼 패밀리 | `RequestStreamRecord` |
| --- | --- |
| `process create` | `ProcessCreate` |
| `file create time` | `FileCreateTime` |
| `network connect` | `NetworkConnect` |
| `process terminate` | `ProcessTerminate` |
| `driver load` | `DriverLoad` |
| `image load` | `ImageLoad` |
| `create remote thread` | `CreateRemoteThread` |
| `raw access read` | `RawAccessRead` |
| `process access` | `ProcessAccess` |
| `file create` | `FileCreate` |
| `registry object add del` | `RegistryObjectAddDel` |
| `registry value set` | `RegistryValueSet` |
| `registry key rename` | `RegistryKeyRename` |
| `file create stream hash` | `FileCreateStreamHash` |
| `pipe event` | `PipeEvent` |
| `dns query` | `DnsQuery` |
| `file delete` | `FileDelete` |
| `process tamper` | `ProcessTamper` |
| `file delete detected` | `FileDeleteDetected` |
| `sysmon service state change` | `SysmonServiceStateChange` |
| `sysmon config change` | `SysmonConfigChange` |
| `sysmon error` | `SysmonError` |
| `endpoint windows event log` | `WindowsEventLog` |
| `endpoint journald` | `Journald` |
| `endpoint auditd` | `Auditd` |
| `endpoint amsi` | `Amsi` |
| `endpoint macos process exec` | `MacosProcessExec` |
| `endpoint macos process exit` | `MacosProcessExit` |
| `endpoint macos file` | `MacosFile` |
| `endpoint macos network` | `MacosNetwork` |
| `endpoint macos event` | `MacosEvent` |
| `endpoint verdict` | `EndpointVerdict` |
| `endpoint host state` | `EndpointHostState` |

`endpoint etw` 레코드는 이를 가리키는 `RequestStreamRecord`가 없으므로
전달하지 않습니다. 전달하는 레코드는 위의 호스트 상태 규칙을 따릅니다. 구독
시작 이후 저장된 레코드만 전달하고 과거 레코드는 재생하지 않으며, 저장 키
시각(충돌 시 1 ns 이동한 시각 포함), 소문자 하이픈 형식의 엔드포인트 ID를 센서로,
저장된 구조체 바이트를 담아 엔드포인트에 수신 확인을 보내기 전에 채널에
넣습니다. 구독 대상은 엔드포인트 ID 또는 모든 센서 값입니다. 표의 레코드
타입 중 `FileCreate`와 `FileDelete`를 제외한 모든 타입의 시계열 생성기 구독은
거부합니다. `FileCreate`와 `FileDelete`의 시계열 생성기 구독은 센서 포트
수집 경로가 전달하는 레코드만 받으며 엔드포인트 진입점의 레코드는 받지
않습니다.

엔드포인트 진입점의 저장과 수신 확인은 구독자를 기다리지 않습니다. 구독자의
채널에 구독이 아직 가져가지 않은 프레임이 이미 4,096개 있으면, 엔드포인트
진입점은 그 구독자에게 보낼 레코드를 버리며 같은 레코드의 다른 구독자는 그대로
받습니다. 버린 레코드는 구독자와 레코드 타입별로 셉니다. 그 수가 0이 아닌
동안 Giganto는 구독자와 레코드 타입별로 1분에 최대 한 번 경고를 남기며, 경고에는
구독, 레코드 타입, 이전 경고 이후 버린 레코드 수가 들어갑니다.

<!-- markdownlint-disable MD013 -->

```text
publish-stream-<sensor>-ProcessCreate: dropped 120 endpoint ProcessCreate records since the previous warning; the subscriber is not taking its records and 4096 frames are pending
```

<!-- markdownlint-enable MD013 -->

센서 포트 수집 경로가 전달하는 레코드는 구독자를 위해 개별적으로 버리지 않으며,
`FileCreate` 또는 `FileDelete` 구독자 채널의 4,096개 프레임에 포함해 셉니다.

하나의 publish 연결에 속한 모든 준지도 학습 구독은 1 GiB의 큐 한도를 공유합니다.
프레임마다 실제 길이에 추가 비용 64바이트를 더해 셉니다. 엔드포인트 프레임도
이 바이트 한도에 포함되며, 별도의 4,096개 프레임 한도와 드롭 보고는 유지됩니다.
다음 프레임을 넣으면 바이트 한도를 초과하는 경우 Giganto는 애플리케이션 오류
코드 2와 사유 `subscriber too slow`로 연결 전체를 닫고 대기 중인 레코드를
해제합니다. 범위 요청을 포함한 다른 스트림도 연결과 함께 끝납니다. 저장과 수신
확인은 구독자를 기다리지 않으며, 저장된 레코드와 다른 연결은 영향을 받지 않습니다.

엔진은 다시 연결하면 빈 큐에서 시작하여 그때부터 저장되는 레코드를 받습니다.
구독 요청의 `start`로 과거 레코드를 재생하지 않으므로, 연결이 닫힐 때 큐에 있던
레코드와 연결 중단 중 저장된 레코드는 실시간 입력에서 빠집니다. 엔진은 범위
요청으로 필요한 레코드를 가져오고 연결 종료로 중단된 범위 요청을 다시 보낼 수
있습니다.

연결 종료 경고는 한 번만 남기며 클라이언트 이름과 주소, 큐의 바이트 수, 가장 큰
구독 세 개, Giganto 시작 이후 해당 클라이언트의 같은 사유로 인한 연결 종료 횟수를
포함합니다. 경고가 반복되면 클라이언트 호스트의 부하와 Giganto 사이의 네트워크를
확인하세요.

시계열 생성기 큐에는 바이트 한도를 적용하지 않으며, 큐 크기 때문에 연결을 닫지
않습니다. 다시 연결하면 마지막으로 기록한 윈도부터 저장된 레코드를 재생합니다.
대신 연결의 큐가 128 MiB에 도달할 때, 그리고 마지막 경고 당시 크기의 두 배가 될
때마다 클라이언트와 가장 큰 구독 세 개를 경고에 남깁니다. 크기가 64 MiB 아래로
내려가면 경고 단계를 초기화합니다. 10분마다 해당 구간의 최대 크기가 1 MiB를
초과했으면 현재 크기와 구간 최대 크기를 바이트로 보고하며, 연결 종료 시에는
항상 전체 연결 기간의 최대 바이트 수를 보고합니다.

## Sysmon 서비스, 구성 변경 및 오류 이벤트

엔드포인트 진입점은 senta-protocol kind 4, 16, 255의 스키마 버전 1을 수락하고
엔드포인트 헤더를 레코드와 함께 저장합니다. 없는 본문 필드는 빈 문자열이
됩니다. 엔드포인트 고객 데이터 삭제 시 이 레코드도 삭제합니다.

`sysmonServiceStateChangeEvents`, `sysmonConfigChangeEvents`,
`sysmonErrorEvents`에 `SysmonEventFilter`를 전달하여 엔드포인트 ID(`sensor`),
저장 키 시각, `agentId`로 필터링하고 앞뒤 페이지를 조회합니다.
`searchSysmonServiceStateChangeEvents`, `searchSysmonConfigChangeEvents`,
`searchSysmonErrorEvents`는 `SearchFilter`에 맞는 저장 시각을 반환합니다.
`sysmonEvents`에도 세 타입이 시각순으로 포함됩니다. 클러스터 피어 조회에서도
같은 필드를 반환하며 헤더가 없는 레코드의 `endpoint`는 `null`입니다.

내보내기 프로토콜은 `sysmon service state change`, `sysmon config change`,
`sysmon error`이며, 기존 Sysmon 필터와 `exportType: "csv"` 또는
`exportType: "json"`을 사용합니다. CSV는 시각, 센서, 클라이언트 레코드 필드를
탭으로 구분합니다. JSON에는 `time`, `sensor`, `agent_name`, `agent_id`,
snake_case 본문 필드와 객체 또는 `null`인 `endpoint`가 포함됩니다.

이 컬럼 패밀리들은 저장 형식을 변경하므로 같은 마이너 버전의 이전 릴리스는
이들이 포함된 데이터베이스를 열 수 없습니다.

## 엔드포인트 판정

엔드포인트 진입점은 `endpoint_verdict`(kind 1400, 스키마 1)를 수신하여
판정과 누락 판정 요약을 `endpoint verdict`에 저장합니다. 보존 정책과
엔드포인트 ID별 고객 데이터 삭제가 적용됩니다. 두 레코드 모두
`RequestStreamRecord::EndpointVerdict`로 실시간 구독자에게 전달됩니다.
센서 포트 수신, Publish 범위 조회, 내보내기는 지원하지 않습니다.

`endpointVerdictEvents(filter, after, before, first, last)`의 필터에는
필수 `sensor`(엔드포인트 ID)와 선택적 `time` 범위를 지정합니다.
클러스터에서는 해당 엔드포인트를 보유한 피어로 조회를 전달합니다.
노드는 저장 필드와 `endpoint`, `rule`, `dropped` 객체를 제공합니다.
64비트 부호 없는 정수는 문자열이며 `dedupKey`, `packSha256`, `sha256`은
소문자 16진수입니다. 알 수 없는 `reason`, `action`, 규칙 `source`도
그대로 반환합니다.

선택적 `record` 유니온은 기존 Sysmon, Windows Event Log, Journald,
Auditd 또는 AMSI 객체를 반환합니다. 시간은 판정의 저장 시간이며,
엔드포인트 헤더에는 증거 레코드의 스키마가 들어갑니다. 증거가 없으면
`record: null`입니다. 잘못된 판정이나 증거는 변환 손실로 처리하며,
판정과 별도 증거 레코드를 모두 저장하지 않습니다.

이 컬럼 패밀리는 저장 형식을 변경하므로 이전 릴리스는 이 컬럼 패밀리가
포함된 데이터베이스를 열 수 없습니다.

## 엔드포인트 AMSI 및 ETW 레코드

엔드포인트 진입점은 senta-protocol kind 1001(AMSI), 1002(ETW)의 스키마 버전
1을 수락합니다. 송신 측 콘텐츠 규칙을 검사하지 않고 디코딩한 콘텐츠, 선택
필드와 ETW 속성 순서를 보존합니다. 디코더가 거부한 본문은 변환 실패 손실로
기록하며 이후 유효한 레코드는 계속 저장할 수 있습니다. 엔드포인트 고객
데이터 삭제 시 이 레코드도 삭제합니다.

`endpointAmsiRawEvents`는 필수 `sensor`(엔드포인트 ID)와 선택적인 저장 키
`time`, `appFamily`, `contentSha256`, `contentState` 필터를 받습니다.
`endpointEtwRawEvents`는 `sensor`와 선택적인 `time`, `provider`, `eventId`를
받습니다. 필터는 AND로 결합되며 `first`/`last`/`after`/`before` 페이지 처리 전에
적용됩니다. SHA-256 비교는 ASCII 대소문자를 구분하지 않으며, 애플리케이션
계열·상태·공급자는 정확히 일치해야 합니다. 두 쿼리 모두 엔드포인트를 보유한
클러스터 피어로 전달됩니다.

AMSI 노드는 저장된 텍스트 또는 소문자 16진수 바이트를 포함하며 알 수 없는
계열과 상태 문자열도 보존합니다. ETW 노드는 저장 순서의
`properties { name text bytes }`를 반환합니다. 바이트는 소문자 16진수이며,
속성이 없으면 빈 목록을 반환합니다. 없는 선택 값은 `null`입니다.

내보내기 프로토콜은 `endpoint amsi`와 `endpoint etw`이며
`exportType: "csv"` 또는 `"json"`을 사용합니다. 필터는 `sensorId`와 `time`만
허용합니다. CSV는 저장 시각, 센서, 클라이언트 레코드 필드를 탭으로 구분하며,
AMSI 본문은 바이트 길이만 포함합니다. JSON은 모든 저장 필드의 snake_case 키,
AMSI 본문, 16진수 바이트, 명시적인 `null`, 엔드포인트 헤더를 포함합니다.
프로세스 시작 시각은 헤더의 이벤트 시각과 같은 문자열 형식입니다.

이 컬럼 패밀리는 저장 형식을 변경하므로 같은 마이너 버전의 이전 릴리스에서는
이를 포함하는 데이터베이스를 열 수 없습니다.

## macOS 엔드포인트 레코드

Giganto는 macOS 엔드포인트의 레코드를 다섯 컬럼 패밀리에 저장합니다. 컬럼
패밀리마다 페이지 단위 쿼리와 내보내기 프로토콜이 하나씩 있으며, 프로토콜 이름은
컬럼 패밀리 이름과 같습니다.

| 컬럼 패밀리 및 내보내기 프로토콜 | 쿼리 |
| --- | --- |
| `endpoint macos process exec` | `endpointMacosProcessExecRawEvents` |
| `endpoint macos process exit` | `endpointMacosProcessExitRawEvents` |
| `endpoint macos file` | `endpointMacosFileRawEvents` |
| `endpoint macos network` | `endpointMacosNetworkRawEvents` |
| `endpoint macos event` | `endpointMacosEventRawEvents` |

차례대로 프로세스 실행과 포크, 프로세스 종료, 파일 생성·이름 변경·삭제, 네트워크
플로의 시작과 끝, 그 밖의 이벤트를 담습니다. 그 밖의 이벤트는 마운트, 로그인, 계정,
시작 항목, 인젝션, 라이브러리, 보안, 통합 로그입니다.

엔드포인트 진입점은 senta-protocol kind 1200–1211의 스키마 버전 1을 수락하고,
각각 다음 `giganto-client` 구조체로 저장합니다.

| 종류 | 구조체 | 컬럼 패밀리 |
| --- | --- | --- |
| 1200 | `MacosProcessExec` | `endpoint macos process exec` |
| 1201 | `MacosProcessExit` | `endpoint macos process exit` |
| 1202 | `MacosFile` | `endpoint macos file` |
| 1203 | `MacosNetwork` | `endpoint macos network` |
| 1204–1211 | `MacosEvent` | `endpoint macos event` |

송신 측 콘텐츠 규칙을 검사하지 않고 받은 값을 그대로 저장합니다. 필수 필드는
`action`, 네트워크 플로의 `flow_id`, 1204–1211의 `event`뿐입니다. 필수 필드가
없거나, 필드의 자료형이 다르거나, `ended_at`이 Unix 에포크 기준 64비트 나노초
범위를 벗어난 본문은 변환 실패 손실로 기록하며, 앞뒤의 다른 레코드는 그대로
저장합니다. macOS 레코드를 증거로 담은 엔드포인트 판정도 같은 방식으로
거부합니다.

보존 정책이 적용되며, 엔드포인트 ID별 고객 데이터 삭제 시 이 레코드도 삭제합니다.
새로 저장한 레코드는 "엔드포인트 호스트 상태" 절에서 설명한 규칙에 따라
준지도 구독자에게 실시간으로 전달합니다. 시계열 생성기 구독, 센서 포트 수신,
Publish 범위 조회는 다섯 종류를 거부합니다. 구독을 거부할 때 Giganto는 스트림을
열고 시작 메시지를 보내기 전에 오류 코드 1로 재설정(reset)합니다. 연결과 다른
구독에는 영향이 없습니다.

모든 쿼리는 필수 `sensor`(엔드포인트 ID)와 저장 키에 대한 선택적 `time` 범위를
받습니다. 일부 쿼리는 다음 선택적 조건도 받습니다.

| 레코드 | 조건 | 일치하는 경우 |
| --- | --- | --- |
| 프로세스 실행 | `image` | 이미지가 정확히 이 경로일 때 |
| 프로세스 실행 | `sha256` | 해시가 같을 때(ASCII 대소문자 무시) |
| 파일 | `targetFilename` | 대상 파일 이름이 정확히 이 경로일 때 |
| 네트워크 | `remoteIp` | 표기와 관계없이 원격 주소가 이 주소일 때 |
| 네트워크 | `remotePort` | 원격 포트가 같을 때 |
| 네트워크 | `dnsQuery` | DNS 이름이 같을 때(ASCII 대소문자 무시) |
| 그 밖의 이벤트 | `sentaKind` | 원래 레코드 종류가 같을 때 |
| 그 밖의 이벤트 | `event` | 이벤트 이름이 정확히 이 값일 때 |

조건은 AND로 결합되며 `first`/`last`/`after`/`before` 페이지 처리 전에 적용됩니다.
지정한 조건에 해당하는 값이 없는 레코드는 일치하지 않습니다. `remoteIp`가 IP
주소가 아니면 오류이며, 0~65535를 벗어난 `remotePort`나 `sentaKind`는 어떤
레코드와도 일치하지 않습니다. 다섯 쿼리 모두 엔드포인트를 보유한 클러스터 피어로
전달됩니다.

각 노드에는 `time`(저장 시각), camelCase 이름의 모든 레코드 필드, 엔드포인트 헤더인
`endpoint`가 있습니다. 알 수 없는 `action`, `event`, `sentaKind` 값을 포함해 저장된
값을 그대로 반환합니다.

- 없는 선택 값은 `null`입니다. 없는 목록(프로세스 실행의 `args`, 이벤트의
  `fields`)은 `[]`입니다.
- 프로세스 ID와 사용자 ID, `dnsCount`, `bytesIn`, `bytesOut`은 숫자 문자열입니다.
  `exitCode`, `signal`, `protocol`, 포트, `sentaKind`는 `Int`입니다.
- `localIp`, `remoteIp`, `flowId`는 문자열, `endedAt`은 `DateTime`, 프로세스 키는
  소문자 16진수 문자열입니다.
- `fields { name text bytes }`는 저장 순서와 반복된 이름을 유지합니다.

내보내기는 `exportType: "csv"` 또는 `"json"`을 사용하며 필터는 `sensorId`와
`time`만 허용합니다. CSV는 저장 시각, 센서, 클라이언트 레코드 필드를 탭으로
구분합니다. JSON에는 `time`, `sensor`, snake_case 이름의 모든 레코드 필드,
`endpoint` 객체가 들어갑니다. 정수는 숫자, 없는 선택 값은 명시적인 `null`, 없는
목록은 `[]`, 프로세스 키는 소문자 16진수입니다. `ended_at`은 헤더의 이벤트 시각과
같은 문자열 형식이며, `fields`는 `{"name", "text", "bytes"}` 객체의 목록입니다.

이 컬럼 패밀리들은 저장 형식을 변경하므로 이전 릴리스는 이들이 포함된
데이터베이스를 열 수 없습니다. 이전 마이너 릴리스의 데이터 디렉터리는
거부하므로 배포를 새로 설치해야 합니다.

## 엔드포인트 Windows 이벤트 로그 필터

`endpointWindowsEventLogEvents`는 `sensor`(엔드포인트 ID)와 선택적인 저장 키
`time`, 그리고 선택적인 `channel`, `provider`, `eventIds`를 받습니다. 필터는
AND로 결합되며 `first`/`last`/`after`/`before` 페이지 처리 전에 적용되므로,
일치하지 않는 레코드는 페이지 크기에 포함되지 않습니다. `channel`과
`provider`는 정확히 일치해야 합니다. `eventIds`는 나열한 ID 중 하나와 일치하면
되며, 알 수 없거나 범위를 벗어난 ID는 아무것과도 일치하지 않고 빈 목록은 어떤
레코드와도 일치하지 않습니다. 필터 대상 컬럼이 없는 레코드는 일치하지 않습니다.

필터는 읽는 양을 줄이지 않습니다. 요청은 페이지가 차고 일치하는 레코드를 하나
더 찾거나 범위가 끝날 때까지 `time` 범위 안의 엔드포인트 레코드를 읽으므로,
호출자는 항상 범위가 정해진 `time`을 지정해야 합니다. `endpointJournaldEvents`와
`endpointAuditdEvents`는 이 세 필드를 거부합니다. 이 쿼리는 엔드포인트를 보유한
클러스터 피어로 필터와 함께 전달됩니다.

## 센서 레코드를 기간으로 삭제

`deleteCustomerData`는 `serviceFqdnList`에 있는 서비스 이름의 레코드를 시각과
관계없이 모두 삭제합니다. 한 센서가 같은 이름으로 여러 고객에게 차례로 속할 수
있습니다. 그런 센서는 그 고객의 것이었던 기간을 `sensorPeriods`로 지정합니다.

```graphql
mutation {
  deleteCustomerData(
    serviceFqdnList: []
    customerId: "7"
    sensorPeriods: [
      {
        sensor: "piglet.node1.example.com"
        periods: [{ start: "1767225600000000000", end: "1769904000000000000" }]
      }
    ]
  )
}
```

- `sensor`는 `piglet.`으로 시작하는 서비스 이름입니다. `start`와 `end`는 1970년
  (UTC)부터의 나노초이며, `start`는 포함하고 `end`는 포함하지 않습니다. `start`가
  없으면 가장 이른 시각부터, `end`가 없으면 이후로 계속되는 기간입니다. 기간의
  순서는 상관없으며, 맞닿거나 겹치는 기간은 합쳐집니다.
- 레코드는 저장 키의 시각으로 삭제합니다. 보존 기간 정리가 쓰는 시각과 같으며,
  패킷은 요청 시각입니다.
- 센서의 통계도 같은 기간으로 삭제합니다. `serviceFqdnList`에 있는 `piglet.`
  이름은 통계를 모두 삭제합니다.
- 레코드가 남아 있는 동안 노드는 그 센서를 계속 알고 있습니다. 마지막 기간에
  `end`가 있으면 연결되어 있는 동안에도 그러하며, 연결과 스트림은 그대로
  이어집니다. 마지막 기간에 `end`가 없으면 연결 상태를 정리합니다.
- 다시 시작으로 중단된 삭제는 같은 기간으로 재개됩니다. 다만 `end`가 없는 기간은
  요청한 시각에 끝납니다.
- 실패한 삭제를 다시 요청할 때는 실패한 삭제의 모든 센서를 같은 기간으로 지정해야
  합니다. 그 삭제가 다시 시작으로 중단된 적이 있으면 `end`가 없는 기간은 여전히
  중단된 요청의 시각에 끝납니다.

센서가 두 목록에 모두 있거나 `sensorPeriods`에 두 번 있는 경우, 이름이 올바르지
않거나 `piglet.`으로 시작하지 않는 경우, 기간이 없는 경우, 기간의 `end`가 `start`
이후가 아닌 경우에는 요청 전체를 거부하고 아무것도 삭제하지 않습니다.
`customerDataDeletionResult`는 두 목록의 이름을 모두 `serviceFqdnList`에
표시합니다.

기간은 별도의 컬럼 패밀리에 저장하므로, 이 릴리스가 연 데이터베이스를 이전
릴리스에서는 열 수 없습니다.

## 세션 패킷

`packets`는 페이지 단위 패킷을, `pcap`은 `requestTime`과 `parsedPcap`을
반환합니다. `pcap`은 범위 내에서 디코딩할 수 있는 처음 10개 패킷을
반환합니다. 두 쿼리의 `PacketFilter`에는 저장 센서인 `sensor`, 세션을 기록한
요청 센서인 `requestedSensor`, 요청 시각인 `requestTime`이 필수입니다.
선택 조건 `packetTime: {start, end}`는 저장 키의 시각으로 범위를 제한하며
끝 시각은 포함하지 않습니다. 페이지 순서도 저장 키의 시각을 따릅니다.
`packets`의 페이지 인자는 `first`, `after`, `last`, `before`입니다.

같은 나노초의 서로 다른 패킷은 충돌 한도 내에서 다음 빈 나노초에 저장합니다.
동일 패킷의 재전송은 중복 저장하지 않습니다. 반환되는 `packetTime`과
`parsedPcap`의 시각은 패킷 본래 시각입니다. 보존 기간은 요청 시각을 기준으로,
삭제 범위는 저장 센서를 기준으로 정합니다.

`packetCounts(requestedSensor: String!, requestTime: DateTime!, sensors:
[String!]!, localOnly: Boolean): [PacketCount!]!`는 저장 센서별 개수와 크기를
반환합니다. 입력 순서대로 센서당 한 항목을 반환하며 중복 센서는 한 번만
포함합니다. 패킷이 없는 센서의 값은 0이고 빈 목록에는 빈 목록을 반환합니다.
각 항목의 `sensor`는 저장 센서, `count`는 패킷 수, `size`는 Base64 인코딩 전
바이트 길이의 합입니다. 개수와 크기는 십진 문자열입니다. 필요한 피어가
실패하거나 저장소 읽기가 실패하면 부분 결과 대신 쿼리 오류를 반환합니다.
`packets`, `pcap`과 같이 디코딩할 수 없는 레코드는 집계에서 건너뜁니다.

세 쿼리 모두 선택 인자 `localOnly: Boolean`을 받습니다. 생략하거나 `false`이면
각 저장 센서의 담당 노드에서 읽습니다. `true`이면 이 노드의 저장소만 읽고
다른 노드에 요청하지 않습니다. 센서가 다른 노드로 이동했어도 남아 있는
패킷을 반환합니다. 호출자가 모든 노드에 직접 요청할 때 이 옵션을 사용합니다.
