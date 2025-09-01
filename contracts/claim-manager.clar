
;; title: claim-manager
;; version: 1.0.0
;; summary: Transparent claim management system with automated processing
;; description: Handles claim submission, investigation tracking, and automated payouts

;; constants
(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-CLAIM-NOT-FOUND (err u101))
(define-constant ERR-INVALID-STATUS (err u102))
(define-constant ERR-CLAIM-ALREADY-PROCESSED (err u103))
(define-constant ERR-INSUFFICIENT-FUNDS (err u104))
(define-constant CONTRACT-OWNER tx-sender)

;; claim status values
(define-constant STATUS-PENDING u0)
(define-constant STATUS-INVESTIGATING u1)
(define-constant STATUS-APPROVED u2)
(define-constant STATUS-REJECTED u3)
(define-constant STATUS-PAID u4)

;; data vars
(define-data-var next-claim-id uint u1)
(define-data-var contract-balance uint u0)

;; data maps
(define-map claims
  uint
  {
    claimant: principal,
    amount: uint,
    description: (string-ascii 500),
    status: uint,
    submitted-at: uint,
    investigated-at: (optional uint),
    processed-at: (optional uint),
    investigator: (optional principal)
  }
)

(define-map claim-evidence
  uint
  {
    evidence-hash: (buff 32),
    submitted-by: principal,
    timestamp: uint
  }
)

(define-map authorized-investigators principal bool)

;; public functions

;; Submit a new claim
(define-public (submit-claim (amount uint) (description (string-ascii 500)))
  (let (
    (claim-id (var-get next-claim-id))
    (current-block burn-block-height)
  )
    (map-set claims claim-id {
      claimant: tx-sender,
      amount: amount,
      description: description,
      status: STATUS-PENDING,
      submitted-at: current-block,
      investigated-at: none,
      processed-at: none,
      investigator: none
    })
    (var-set next-claim-id (+ claim-id u1))
    (ok claim-id)
  )
)

;; Submit evidence for a claim
(define-public (submit-evidence (claim-id uint) (evidence-hash (buff 32)))
  (let (
    (claim (unwrap! (map-get? claims claim-id) ERR-CLAIM-NOT-FOUND))
    (current-block burn-block-height)
  )
    (asserts! (or (is-eq tx-sender (get claimant claim))
                  (default-to false (map-get? authorized-investigators tx-sender)))
              ERR-UNAUTHORIZED)
    (map-set claim-evidence claim-id {
      evidence-hash: evidence-hash,
      submitted-by: tx-sender,
      timestamp: current-block
    })
    (ok true)
  )
)

;; Assign investigator to claim
(define-public (assign-investigator (claim-id uint) (investigator principal))
  (let (
    (claim (unwrap! (map-get? claims claim-id) ERR-CLAIM-NOT-FOUND))
    (current-block burn-block-height)
  )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (asserts! (is-eq (get status claim) STATUS-PENDING) ERR-INVALID-STATUS)
    
    (map-set claims claim-id (merge claim {
      status: STATUS-INVESTIGATING,
      investigated-at: (some current-block),
      investigator: (some investigator)
    }))
    
    ;; Add investigator to authorized list
    (map-set authorized-investigators investigator true)
    (ok true)
  )
)

;; Process claim decision (approve/reject)
(define-public (process-claim (claim-id uint) (approved bool))
  (let (
    (claim (unwrap! (map-get? claims claim-id) ERR-CLAIM-NOT-FOUND))
    (current-block burn-block-height)
    (new-status (if approved STATUS-APPROVED STATUS-REJECTED))
  )
    (asserts! (or (is-eq tx-sender CONTRACT-OWNER)
                  (is-eq (some tx-sender) (get investigator claim)))
              ERR-UNAUTHORIZED)
    (asserts! (is-eq (get status claim) STATUS-INVESTIGATING) ERR-INVALID-STATUS)
    
    (map-set claims claim-id (merge claim {
      status: new-status,
      processed-at: (some current-block)
    }))
    
    ;; Auto-payout if approved and funds available
    (if (and approved (>= (var-get contract-balance) (get amount claim)))
      (begin
        (try! (as-contract (stx-transfer? (get amount claim) (as-contract tx-sender) (get claimant claim))))
        (var-set contract-balance (- (var-get contract-balance) (get amount claim)))
        (map-set claims claim-id (merge claim {
          status: STATUS-PAID,
          processed-at: (some current-block)
        }))
        (ok {approved: approved, paid: true})
      )
      (ok {approved: approved, paid: false})
    )
  )
)

;; Fund the contract
(define-public (fund-contract (amount uint))
  (begin
    (try! (stx-transfer? amount tx-sender (as-contract tx-sender)))
    (var-set contract-balance (+ (var-get contract-balance) amount))
    (ok (var-get contract-balance))
  )
)

;; read only functions

;; Get claim details
(define-read-only (get-claim (claim-id uint))
  (map-get? claims claim-id)
)

;; Get claim evidence
(define-read-only (get-claim-evidence (claim-id uint))
  (map-get? claim-evidence claim-id)
)

;; Get contract balance
(define-read-only (get-contract-balance)
  (var-get contract-balance)
)

;; Get next claim ID
(define-read-only (get-next-claim-id)
  (var-get next-claim-id)
)

;; Check if investigator is authorized
(define-read-only (is-authorized-investigator (investigator principal))
  (default-to false (map-get? authorized-investigators investigator))
)

;; Get claims by status
(define-read-only (get-claim-status (claim-id uint))
  (match (map-get? claims claim-id)
    claim (some (get status claim))
    none
  )
)
