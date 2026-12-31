/**
 * 메일 원문 헤더 분석 탭의 샘플 입력 2종.
 * - NORMAL_SAMPLE: SPF/DKIM/DMARC 모두 통과한 정상 메일
 * - PHISHING_SAMPLE: DMARC 실패 + 도메인 불일치가 조합된 피싱 의심 메일
 *   (X-Spam-Note 헤더에 <script> 태그가 포함되어 있어 텍스트 이스케이프 검증용)
 */

export const NORMAL_SAMPLE = `Received: from mail-by2-example-com.filter.example.net (mail-by2.example.net [198.51.100.24])
	by mx1.trustedcorp.com with ESMTPS id 8Hk2x0QpLw9zR for <user@trustedcorp.com>;
	Thu, 13 Mar 2025 09:12:44 +0000
Received: from smtp-out.kruptosoft.kr (smtp-out.kruptosoft.kr [203.0.113.45])
	by mail-by2-example-com.filter.example.net (Postfix) with ESMTPS id 5Fw8L2Nq7cKd1
	for <user@trustedcorp.com>; Thu, 13 Mar 2025 09:12:41 +0000
Received: from [10.10.5.31] (host-dynamic.kruptosoft.kr [203.0.113.90])
	(authenticated bits=0)
	by smtp-out.kruptosoft.kr (Postfix) with ESMTPSA id A1B2C3D4E5F6;
	Thu, 13 Mar 2025 18:12:39 +0900
Authentication-Results: mx1.trustedcorp.com;
	dmarc=pass (p=quarantine dis=none) header.from=kruptosoft.kr;
	spf=pass (smtp.mailfrom=notify@kruptosoft.kr) header.from=kruptosoft.kr;
	dkim=pass (2048-bit key; unprotected) header.d=kruptosoft.kr header.i=@kruptosoft.kr header.b=Kx9Lm2Pq
Return-Path: <notify@kruptosoft.kr>
Delivered-To: user@trustedcorp.com
Received: from mx1.trustedcorp.com (mx1.trustedcorp.com [192.0.2.77])
	by mail.trustedcorp.com with ESMTPS id ZK9JH76L for <user@trustedcorp.com>;
	Thu, 13 Mar 2025 09:12:45 +0000
From: 크립토소프트 알림 <notify@kruptosoft.kr>
To: user@trustedcorp.com
Subject: 서비스 점검 및 보안 업데이트 안내
Date: Thu, 13 Mar 2025 18:12:38 +0900
Message-ID: <20250313.091238.A1B2C3D4@kruptosoft.kr>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8`;

export const PHISHING_SAMPLE = `Received: from unknown (unknown [185.24.7.113])
	by mx2.mailfilter.kr with ESMTPS id QPLM45TR98X1 for <victim@example.co.kr>;
	Wed, 12 Mar 2025 22:03:17 -0500
Received: from [192.168.0.99] (unknown [185.24.7.113])
	(authenticated bits=0)
	by mx2.mailfilter.kr (Postfix) with ESMTPSA id B0X9Z7K2M1;
	Wed, 12 Mar 2025 22:03:15 -0500
Authentication-Results: mx2.mailfilter.kr;
	dmarc=fail (p=reject dis=none) header.from=kruptosoft.kr;
	spf=softfail (smtp.mailfrom=campaign@spam-relay-883.ru) header.from=kruptosoft.kr;
	dkim=none header.d=kruptosoft.kr
Return-Path: <campaign@spam-relay-883.ru>
Delivered-To: victim@example.co.kr
From: 크립토소프트 보안팀 <security-alert@kruptosoft.kr>
To: victim@example.co.kr
Reply-To: recovery-team@mail-kruptosoft-login.ru
Subject: 계정 비밀번호 즉시 확인 필요 - 정지 전 마지막 안내
Date: Wed, 12 Mar 2025 22:03:11 -0500
Message-ID: <20250312.220311.B0X9Z7K2@spam-relay-883.ru>
X-Spam-Note: <script>alert(1)</script>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8`;
