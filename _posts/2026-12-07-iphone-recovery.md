---
layout: post
title: "무한사과 아이폰 사진복구 프로젝트"
author: "say2"
categories: [sideproject, forensic, iOS]
---

## 개요

사건의 발단은.. 다니고 있는 대학원에 아는 지인분이 2020년에 잠들어버린 iphone의 사진복구를 할 수 있는지 물어보신 것으로 시작되었다. 
무한사과 1110에 걸린 휴대폰이라고 하셨고, 그간 여러 업체에 맡겨 100만원이 넘는 돈을 선수금으로 지불했지만, 잘 안되셨다고 한다.
업체들도 실패했다고 했는데, 나는 업체들처럼 하드웨어 장비도 없고 한 입장에서 솔직히 자신은 없고 그냥 한번 봐보기만 하겠다고 했다. 
개인적으로 AI덕도 좀 보고 재밌게 했어서 시도 과정을 기록한다.

## 시도

### 0. 무한사과 1110이란?

아이폰의 부팅을 위해 필요한 최소한의 저장공간이 있는데, 이 저장공간을 남기지 않고 저장공간이 초과되는 경우가 발생할 수 있다. 
나는 뭐 사진을 많이 안찍어서 겪어보지는 않았지만, 아이폰에서 저장공간이 초과할 것 같을 때 file write를 거부하지 않고, 알람만 띄워주는

### 1. 정상 업데이트 (당연히) 실패

휴대폰은 켜지지 않았다. 애플로고가 잠깐뜨고 복구모드로 들어갈 뿐이었다. 여러번 반복해도 마찬가지.(운좋게 부팅 성공해서 벗어난 케이스가 있다 하더라 ㅋㅋ) 혹시 몰라서 정상 ipsw파일을 올려서 업데이트를 시도해보았지만 실패. 여러 방식으로 업데이트를 시도해보았지만, 역시 저장공간 부족으로 실패였다. 여기서 1110 에러번호를 확인했다. 
(error : AMRestoreErrorDomain 1110, Insufficient space for upgrade install)  
애플로고->복구모드 의 반복이었다. 그래서 뭐 장비없이 할 수 있난 방법이 없지않나 하고 그냥 휴대폰을 돌려주려고 했다. 

### 2. bootrom취약점을 이용한 새로운 시도?

처음에 휴대폰을 받을때는 iphoneXR이라고 하셧는데, 분석하려고 보니 타깃 폰은 iphoneX였고 iphoneX는 A11칩은 딱 bootrom 취약점이 존재하는 마지막 버전이다. codex와 checkra1n의 가능성에 대해서 조사했고, ㅇㅋ 시도해볼만하다는 각이 섰다. codex와 함께라면 두렵지 않다 ㅎㅎ

#### DFU진입

근데 여기서 의외의 복병이 있었다. bootrom취약점을 트리거하려면 DFU(Device Firmware Update)모드 진입을 해야하는데, 몇번을 시도해보았지만 도저히 dfu모드 진입이 안됐다. 
아차하고 예전에 checkra1n으로 루팅을 하던 기억을 되짚어보니, c-lightning cable은 진입이 잘 안됐던게 기억이 났다. 
(gpt 피셜 USB-C–Lightning은 USB-A–Lightning과 액세서리 ID가 달라서, 초기 부팅 단계에서 연결 감지에 필요한 전압 신호를 제대로 처리하지 못할 수 있다고 한다.)

그래서 예전에 분명히 집에 존재했던 USB-A-ligetning케이블을 찾아 헤맸는데, 결론은 못찾았다. 그래서 케이블을 구매하게 되었는데, 여기서 뭔가 인생이 기존의 인생보다 과하게 바빠져서 까먹게 되었다. 
그래서 TMI지만 어쩌다보니 죄송하게도 휴대폰 받고 1~2달 뒤에 케이블을 구매하고 본격적으로 시작을 했다.. 

케이블이 있다면 DFU진입은 쉽다. 볼륨up-볼륨down-잠금버튼(꾹) 을 순서대로 하나씩 누른다음 휴대폰이 꺼지면 잠금버튼과 볼륨 down버튼을 동시에 5초, 그다음 잠금버튼에서 손을 떼고 볼륨down버튼만 누르고 있으면 된다. 

#### checkm8

`checkm8` `checkra1n`은 같은 부트롬 취약점을 이용한 도구다. `checkra1n`이 좀 더 익숙한데, checkm8이 exploit이고 checkra1n은 이걸 이용한 탈옥도구라고 생각하면 된다.
부트롬 취약점에 대한 설명은 생략하겠다. 이 취약점은 OS에 있는게 아니라 취약한 칩셋이면 소프트웨어 업데이트와 무관하게 영구적인 취약점이라고 생각하면 된다.

아무튼 이 부트롬 취약점 익스플로잇인 `checkm8`을 사용하게 되면 결과적으로 bootrom에서 코드 실행을 얻을 수가 있다. 

#### sshrd

iphone은 android 기기처럼 adb같은 디버깅 툴이 없어서, ssh나 shell 접근이 기본적으로 불가능하다.
sshrd는 checkm8과 체이닝하여, 디바이스에서 ssh로 디바이스에 접근할 수 있도록 해주는 도구이다.

sshrd가 지금 상황에서 좋은점은, ram disk를 이용한다는 점이다. 
현재 문제는 하드디스크 용량이 부족해서 부팅이 안되는데, RAM을 저장공간처럼 사용해서 부팅에 필요한 필요한 저장공간을 아낀상태여서 부팅이 가능해진다. 부팅시 파일시스템과 연결한다면, iphone 정상부팅이 아니더라도 안에 있는 사진 파일들을 가져올 수 있는 셈이다. 

iphone에는 두개의 부팅프로그램이 있는데, iBSS(iBoot Single Stage)와 iBEC(iBoot Epoch Change)이 되겠다. 
iBSS가 먼저 실행되고 초기셋업 후 iBEC을 로드하면 iBEC이 커널, 부팅이미지를 로드해서 OS를 실행시키는데, 우리는 checkm8에서 부트롬 코드실행이 있음으로, 수정한 iBSS와 iBEC를 올릴 수 있다. 
기기와 버전에 맞는 Apple 펌웨어에서 추출한 iBSS, iBEC의 부팅코드와 검증코드를 수정한다음, usb를 통해 기기에 넣어주고 실행시킬수 있다. 
여기서 iBEC에 특정 부팅값을 넣어주면(rd=md0) ramdisk를 root filesystem으로 사용할 수 있게 된다. 

이때 우리가 sshd를 넣은 ramdisk.img4를 만들어서 ramdisk에 올려주면, ramdisk로 부팅시 ssh접속이 가능하게 된다. 
이제 iBEC이 커널과 나머지 부팅에 필요한 파일들을 ram에 받아서 실행시켜주면 커널이 ramdisk를 연결하고 우리가 넣은 img가 올라가서 sshd를 포함한 서비스들이 실행이된다. 

이 과정에서 아이폰의 저장공간을 사용하지 않고 RAM에서 해결하기 때문에, 무한사과 상황에서도 실행이 가능하다.

#### 파일 읽기 시

ssh로 접속을 해서 아이폰의 저장공간을 mount하고 파일을 삭제하려고 하니, ENOSPC (no space) 에러로 삭제조차 불가능했다.
이 외에 파일 삭제를 위한 몇가지 시도를 했으나 실패하였다.  
codex에 의하면 메타데이터 갱신을 위한 공간이 필요한데, 이 공간조차 없기 때문이라고 한다.
```
rm: /mnt2/containers/Bundle/Application/CC524D2F-9E69-4F19-BFA4-59DD141C54A3/MobileGarageBand.app/nl.lproj/LocalizableDfWoodwind.strings: No space left on device
rm: /mnt2/containers/Bundle/Application/CC524D2F-9E69-4F19-BFA4-59DD141C54A3/MobileGarageBand.app/nl.lproj/LocalizableSmartMappings.strings: No space left on device
```
ssh로 연결이 되었으니, 아이폰 디스크의 마운트가 가능하다. 그 중 Data 볼륨을 마운트했지만 파일 목록이나 일부 메타데이터만 볼 수 있었고, 보호된 사진 파일은 읽어지지 않았다. APFS(Apple File System)에서 차단하는 것이고, open에서 에러가 났다. APFS에서 초기화되어있지 않은 부분이 있어 open에는 추가적인 작업이 필요했다. 다음 이미지 복호화단계에서 알아보겠다. 

#### 이미지 복호화

A. keybag 로드 

아이폰은 파일마다 고유한 키가 있고 AES암호화 되어있다(https://support.apple.com/ko-kr/guide/security-pdf/sece8608431d/1/web/1), 이 키들의 묶음을 keybag 이라한다. sshrd에서는 keybag이 로드가 안되어있는 상황이고, 이 keybag을 로드이 로드가 되어야 파일이 복호화가 가능하다.
 
키백을 로드하려면 kernel extension 중 하나인 AppleKeyStore에 selector 6 요청을 통해 로드할 수 있다. 
로드가 성공적으로 되면 리턴되는 핸들을 통해 selector 5 call을 하면 이 keybag을 system keybag으로 지정할 수 있다. 
아래와 같은 방식으로 호출가능하다.
```c

  uint64_t handle = UINT64_MAX;
  uint32_t count = 1;

  /* selector 6: 기존 키백을 로드하고 핸들을 받음 */
  kern_return_t kr = IOConnectCallMethod(
      client, 6,
      NULL, 0,
      CFDataGetBytePtr(keys), 4,
      &handle, &count,
      NULL, NULL
  );

  /* selector 5: 받은 핸들의 키백을 시스템 키백으로 지정 */
  uint64_t system_input[4] = {handle, 0, 0, 0};
  kr = IOConnectCallMethod(
      client, 5,
      system_input, 4,
      NULL, 0,
      NULL, NULL,
      NULL, NULL
  );
  ```

 근데 여기서 SEP panic이 발생했다. SEP(Secure Enclave Processor)는 암호화키나 암호에 관련된 작업을 처리하는 별도 보안 프로세서다. 
 ```
   panic(cpu 0 caller 0xfffffff01322d228): SEP Panic: :sskg/skgs: 0x00017328 0x0000c16c 0x000130e0 0x00012c8c 0x00013194
  0x000142b0 0x000141ac 0x000140b0 [hnjio]
  Panic app vers: 1267.140.1
  Root task tag: AppleSEPOS-1267.140.1
  Firmware type: SEPI
  SEP state: 7
  Boot state: 32
  Boot args: rd=md0 debug=0x12014a -v wdt=-1
  ```
  이게 sskg(SEP에서 사용하는 키 관련 서비스 Secure Key Generation Service)에서 AES관련 요청을 하다가 실패하자 panic을 일으킨 케이스였다. 

  여기서 처음 부팅프로그램 iBSS,iBEC에서 BPR(Boot Progress Register)이라는 하드웨어 플래그를 세팅하는데, 이 플래그는 기기가 DFU나 복구 모드 같은 부팅 상태에 들어갔음을 나타내는 하드웨어 플래그로 SEP는 이 값의 세팅유무를 체크하고 데이터 접근을 제한하게 된다. 
  이 값이 내부 기능에 영향을 미쳤을 것이라고 추정하고, BPR을 세팅하는 부분을 지워서 다시 iBSS, iBEC을 올리니, 키백로드가 성공했다. 

  키백을 마운트한 Data에 연결을 했고, 연결은 잘되었지만 여전히 file open이 실패했다. 

B. unlock 

키백은 연결이 되었으나 특정 클래스 키들은 사용에 있어 추가 보안이 걸려있기 때문에 여전히 키를 사용할 수 없는 상태였다. 키를 사용할 수 있게 만들 수 있는 방법은 키의 등급에 따라 다른데, 사진 데이터의 경우에는 Class C로 첫 Unlock을 만들면 접근 가능해지는 키이다.(cold device상태에서만 X) 

아무튼 unlock이 필요한데,
처음에는 `int MKBUnlockDevice(CFDataRef passcode, CFDictionaryRef options);` userland 함수가 있어 passcode를 넣고, unlock을 시도했다. 하지만 이 함수 내부에서 keybagd,nfcd와 같은 userland service가 없어 정상적으로 unlock이 되지 않았다.
그래서 low level로 kernel api를 직접적으로 호출하니(AppleKeyStore selector 9), 0xe007c015가 리턴되었고, 이는 `SeshatUnlock`이라는 과정이 필요하는걸 의미한다.

`Seshat`은 NFC 보안칩 안에서 실행되는 프로그램의 이름이고, SEP가 unlock에 필요한 정보를 얻는데 도움을 준다고 한다.
아무튼 서비스 부재로 인해 동작하지 않은 Seshat쪽 과정을 따로 수행하는 코드를 만들어 해결했다.
`PN548_API` 드라이버를 열면 `Seshat`과 직접 커뮤니케이션을 할 수 있다. 여기에 아이폰 기기 비밀번호(지인분께 받았다)의 SHA-256값을 보내면, 16바이트짜리 secret value와 counter를 리턴하는데, 이 값을 SEP에 전달하면 된다. 

unlock관련 코드 snippet은 아래와 같다.  
```c
  // NFC 컨트롤러를 거쳐 Secure Element(eSE)에 command를 보냄. 

  void *api = dlopen("/usr/lib/PN548_API.dylib", RTLD_NOW | RTLD_LOCAL);


  DriverConfig config = {0};
  uint8_t supported = 1;
  void *driver = open_driver(&config, &supported);
  load_stack(driver, 0);

  DiscoveryConfig discovery = {0};
  uint32_t routing[4] = {1, 0, 0, 0};
  set_config(driver, &discovery, routing);  // eSE로 가는 내부 경로

  const uint8_t select[] = {
      0x00, 0xa4, 0x04, 0x00, 0x08,
      0x48, 0x45, 0x44, 0x53, 0x5f, 0x41, 0x50, 0x50, 0x00
  };
  NFData *request = data_create(select, sizeof(select));
  uint32_t transport = UINT32_MAX;
  NFData *response = transceive(driver, 1, request, &transport);

  if (transport != 0 || response_status(response) != 0x9000)
      return -1
  ...

// 비밀번호에서 해시를 만들어 기존 슬롯에 derive 요청

  uint8_t hash[32], secret[16], command[38];
  CC_SHA256(passcode, (CC_LONG)used, hash);

  command[0] = 0x80;
  command[1] = 0x01;       // derive
  command[2] = slot;       // 이 기기에서 확인한 기존 슬롯: 1
  command[3] = 0;
  command[4] = 32;
  memcpy(command + 5, hash, 32);
  command[37] = 0;

  request = data_create(command, sizeof(command));
  response = transceive(driver, 1, request, &transport);

  if (transport != 0 || response_status(response) != 0x9000 ||
      response->length < 22)
      /* derive 실패 */;

  const uint8_t *p = response->bytes;
  uint32_t counter =
      ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
      ((uint32_t)p[2] << 8)  | p[3];
  memcpy(secret, p + 4, 16);
  ...
  // SEP에 응답을 전달하고 최종 unlock
  // Seshat에서 받은 secret 전
  uint64_t uid = 0;
  IOConnectCallMethod(aks, 0x45, &uid, 1,
                      secret, sizeof(secret),
                      NULL, NULL, NULL, NULL);       // selector 69

  uint8_t nonce[5] = {
      2, counter >> 24, counter >> 16, counter >> 8, counter
  };
  // 반환된 카운터로 nonce 설정
  IOConnectCallMethod(aks, 0x58, &uid, 1,
                      nonce, sizeof(nonce),
                      NULL, NULL, NULL, NULL);       // selector 88

  uint64_t inputs[3] = {
      0, (uint64_t)(uintptr_t)passcode, used
  };

  // 비밀번호로 최종 unlock 요청
  kern_return_t result =
      IOConnectCallMethod(aks, 9, inputs, 3,
                          NULL, 0, NULL, NULL, NULL, NULL);

  printf("result=%08x lock_state=%d\n", result, lock_state(NULL));
```
unlock작업 수행 후에는 사진 파일이 정상적으로 읽혔다!

전체 복호화 끗
![decrypted_pic](/assets/img/post/image-20261204-recovery.png)

## 소감 

글이 좀 길어졌지만, 짧은 소감으로는 처음에는 귀찮은 일이라 차일피일 미루다가 시작했는데, 개인적으로 재밌게 했다. 확실히 AI가 새로운걸 할때 지식의 갭을 많이 줄여주는 것도 다시 한번 느꼇고, 맨땅에 헤딩했으면 한달은 걸렸을 것 같다. 
결국 180G가 넘는 파일을 복구했고, 지인분께는 거이 결혼이후 몇년치의 추억이 그 핸드폰 하나에 있었다고 하셨는데, 한 가족의 소중한 추억을 되살려드린 느낌이라 굉장히 뿌듯했다.





---
reference
- https://checkm8.info/
- https://github.com/verygenericname/SSHRD_Script
- https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf
