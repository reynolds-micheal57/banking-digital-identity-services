(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-INVALID-IDENTITY (err u101))
(define-constant ERR-IDENTITY-NOT-FOUND (err u102))
(define-constant ERR-INVALID-STATUS (err u103))
(define-constant ERR-FRAUD-DETECTED (err u104))

(define-data-var next-identity-id uint u0)
(define-data-var next-biometric-id uint u0)
(define-data-var next-document-id uint u0)

(define-map identities
  { identity-id: uint }
  {
    principal-address: principal,
    full-name: (string-ascii 100),
    date-of-birth: uint,
    verification-status: (string-ascii 20),
    kyc-level: uint,
    risk-score: uint,
    verified-at: uint,
    active: bool
  }
)

(define-map biometric-data
  { biometric-id: uint }
  {
    identity-id: uint,
    biometric-type: (string-ascii 30),
    template-hash: uint,
    captured-at: uint,
    confidence-score: uint,
    verified: bool
  }
)

(define-map documents
  { document-id: uint }
  {
    identity-id: uint,
    document-type: (string-ascii 50),
    document-number: (string-ascii 50),
    issuer-country: (string-ascii 30),
    expiry-date: uint,
    verified: bool,
    validation-date: uint
  }
)

(define-map fraud-checks
  { identity-id: uint }
  {
    sanctioned-list-check: bool,
    pep-check: bool,
    identity-theft-check: bool,
    duplicate-check: bool,
    overall-fraud-status: bool,
    check-timestamp: uint
  }
)

(define-public (register-identity
  (full-name (string-ascii 100))
  (date-of-birth uint)
  (kyc-level uint))
  (let ((identity-id (var-get next-identity-id)))
    (asserts! (> (len full-name) u0) ERR-INVALID-IDENTITY)
    (asserts! (> date-of-birth u0) ERR-INVALID-IDENTITY)
    (asserts! (and (>= kyc-level u1) (<= kyc-level u3)) ERR-INVALID-STATUS)
    (map-set identities
      { identity-id: identity-id }
      {
        principal-address: tx-sender,
        full-name: full-name,
        date-of-birth: date-of-birth,
        verification-status: "pending",
        kyc-level: kyc-level,
        risk-score: u50,
        verified-at: u0,
        active: false
      }
    )
    (var-set next-identity-id (+ identity-id u1))
    (ok identity-id)
  )
)

(define-public (add-biometric
  (identity-id uint)
  (biometric-type (string-ascii 30))
  (template-hash uint)
  (confidence-score uint))
  (let ((biometric-id (var-get next-biometric-id)))
    (asserts! (is-some (map-get? identities { identity-id: identity-id })) ERR-IDENTITY-NOT-FOUND)
    (asserts! (and (>= confidence-score u1) (<= confidence-score u100)) ERR-INVALID-STATUS)
    (map-set biometric-data
      { biometric-id: biometric-id }
      {
        identity-id: identity-id,
        biometric-type: biometric-type,
        template-hash: template-hash,
        captured-at: burn-block-height,
        confidence-score: confidence-score,
        verified: false
      }
    )
    (var-set next-biometric-id (+ biometric-id u1))
    (ok biometric-id)
  )
)

(define-public (add-document
  (identity-id uint)
  (document-type (string-ascii 50))
  (document-number (string-ascii 50))
  (issuer-country (string-ascii 30))
  (expiry-date uint))
  (let ((document-id (var-get next-document-id)))
    (asserts! (is-some (map-get? identities { identity-id: identity-id })) ERR-IDENTITY-NOT-FOUND)
    (asserts! (> expiry-date burn-block-height) ERR-INVALID-STATUS)
    (map-set documents
      { document-id: document-id }
      {
        identity-id: identity-id,
        document-type: document-type,
        document-number: document-number,
        issuer-country: issuer-country,
        expiry-date: expiry-date,
        verified: false,
        validation-date: u0
      }
    )
    (var-set next-document-id (+ document-id u1))
    (ok document-id)
  )
)

(define-public (conduct-fraud-check
  (identity-id uint)
  (sanctioned bool)
  (pep bool)
  (theft-check bool)
  (duplicate bool))
  (let ((identity (map-get? identities { identity-id: identity-id })))
    (asserts! (is-some identity) ERR-IDENTITY-NOT-FOUND)
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (let ((fraud-detected (or (or sanctioned pep) (or theft-check duplicate))))
      (map-set fraud-checks
        { identity-id: identity-id }
        {
          sanctioned-list-check: sanctioned,
          pep-check: pep,
          identity-theft-check: theft-check,
          duplicate-check: duplicate,
          overall-fraud-status: fraud-detected,
          check-timestamp: burn-block-height
        }
      )
      (if fraud-detected
        (err ERR-FRAUD-DETECTED)
        (ok true)
      )
    )
  )
)

(define-public (approve-verification
  (identity-id uint)
  (new-risk-score uint))
  (let ((identity (map-get? identities { identity-id: identity-id })))
    (asserts! (is-some identity) ERR-IDENTITY-NOT-FOUND)
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (asserts! (<= new-risk-score u100) ERR-INVALID-STATUS)
    (let ((current-identity (unwrap! identity ERR-IDENTITY-NOT-FOUND)))
      (map-set identities
        { identity-id: identity-id }
        (merge current-identity {
          verification-status: "verified",
          risk-score: new-risk-score,
          verified-at: burn-block-height,
          active: true
        })
      )
      (ok true)
    )
  )
)

(define-public (reject-verification (identity-id uint))
  (let ((identity (map-get? identities { identity-id: identity-id })))
    (asserts! (is-some identity) ERR-IDENTITY-NOT-FOUND)
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (let ((current-identity (unwrap! identity ERR-IDENTITY-NOT-FOUND)))
      (map-set identities
        { identity-id: identity-id }
        (merge current-identity {
          verification-status: "rejected",
          active: false
        })
      )
      (ok true)
    )
  )
)

(define-read-only (get-identity (identity-id uint))
  (map-get? identities { identity-id: identity-id })
)

(define-read-only (get-biometric (biometric-id uint))
  (map-get? biometric-data { biometric-id: biometric-id })
)

(define-read-only (get-document (document-id uint))
  (map-get? documents { document-id: document-id })
)

(define-read-only (get-fraud-check (identity-id uint))
  (map-get? fraud-checks { identity-id: identity-id })
)
