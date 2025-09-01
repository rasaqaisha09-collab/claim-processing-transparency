
;; title: fraud-detector
;; version: 1.0.0
;; summary: Automated fraud detection system for claim processing
;; description: Analyzes claim patterns and assigns risk scores to detect potential fraud

;; constants
(define-constant ERR-UNAUTHORIZED (err u200))
(define-constant ERR-INVALID-PARAMETERS (err u201))
(define-constant ERR-CLAIMANT-NOT-FOUND (err u202))
(define-constant CONTRACT-OWNER tx-sender)

;; fraud risk levels
(define-constant RISK-LOW u0)
(define-constant RISK-MEDIUM u1)
(define-constant RISK-HIGH u2)
(define-constant RISK-CRITICAL u3)

;; detection thresholds
(define-constant MAX-CLAIMS-PER-WEEK u5)
(define-constant HIGH-AMOUNT-THRESHOLD u1000000) ;; 1M microSTX
(define-constant SUSPICIOUS-PATTERN-THRESHOLD u3)

;; data vars
(define-data-var total-claims-analyzed uint u0)
(define-data-var total-fraud-flags uint u0)

;; data maps
(define-map claimant-history
  principal
  {
    total-claims: uint,
    total-amount: uint,
    last-claim-block: uint,
    claims-this-week: uint,
    fraud-score: uint,
    flagged-count: uint
  }
)

(define-map fraud-reports
  uint ;; claim-id
  {
    risk-level: uint,
    fraud-score: uint,
    flags: (list 10 (string-ascii 100)),
    analyzed-at: uint,
    analyzer: principal
  }
)

(define-map suspicious-patterns
  (buff 20) ;; pattern hash
  {
    pattern-type: (string-ascii 50),
    occurrence-count: uint,
    first-seen: uint,
    last-seen: uint
  }
)

;; public functions

;; Analyze a claim for fraud indicators
(define-public (analyze-claim 
    (claim-id uint) 
    (claimant principal) 
    (amount uint) 
    (submitted-at uint)
  )
  (let (
    (history (default-to 
      {total-claims: u0, total-amount: u0, last-claim-block: u0, 
       claims-this-week: u0, fraud-score: u0, flagged-count: u0}
      (map-get? claimant-history claimant)
    ))
    (current-block burn-block-height)
    (weeks-since-last (/ (- current-block (get last-claim-block history)) u1008)) ;; ~1 week in blocks
  )
    
    ;; Update claimant history
    (let (
      (claims-this-week (if (< weeks-since-last u1) 
                           (+ (get claims-this-week history) u1)
                           u1))
      (new-total-claims (+ (get total-claims history) u1))
      (new-total-amount (+ (get total-amount history) amount))
    )
      
      ;; Calculate fraud score based on multiple factors
      (let (
        (frequency-score (if (> claims-this-week MAX-CLAIMS-PER-WEEK) u30 u0))
        (amount-score (if (> amount HIGH-AMOUNT-THRESHOLD) u25 u0))
        (pattern-score (calculate-pattern-score claimant amount))
        (history-score (if (> (get flagged-count history) u0) u20 u0))
        (total-fraud-score (+ frequency-score amount-score pattern-score history-score))
        (risk-level (determine-risk-level total-fraud-score))
      )
        
        ;; Update claimant history
        (map-set claimant-history claimant {
          total-claims: new-total-claims,
          total-amount: new-total-amount,
          last-claim-block: current-block,
          claims-this-week: claims-this-week,
          fraud-score: total-fraud-score,
          flagged-count: (if (> risk-level RISK-LOW) 
                           (+ (get flagged-count history) u1)
                           (get flagged-count history))
        })
        
        ;; Create fraud report
        (let (
          (flags (generate-fraud-flags 
                   claims-this-week 
                   amount 
                   (get flagged-count history)))
        )
          (map-set fraud-reports claim-id {
            risk-level: risk-level,
            fraud-score: total-fraud-score,
            flags: flags,
            analyzed-at: current-block,
            analyzer: tx-sender
          })
          
          ;; Update analytics
          (var-set total-claims-analyzed (+ (var-get total-claims-analyzed) u1))
          (if (> risk-level RISK-LOW)
            (var-set total-fraud-flags (+ (var-get total-fraud-flags) u1))
            true
          )
          
          (ok {
            claim-id: claim-id,
            risk-level: risk-level,
            fraud-score: total-fraud-score,
            requires-investigation: (> risk-level RISK-MEDIUM)
          })
        )
      )
    )
  )
)

;; Report suspicious activity
(define-public (report-suspicious-activity 
    (claimant principal) 
    (pattern-type (string-ascii 50))
    (pattern-hash (buff 20))
  )
  (let (
    (current-pattern (map-get? suspicious-patterns pattern-hash))
    (current-block burn-block-height)
  )
    (match current-pattern
      existing-pattern
        (map-set suspicious-patterns pattern-hash {
          pattern-type: pattern-type,
          occurrence-count: (+ (get occurrence-count existing-pattern) u1),
          first-seen: (get first-seen existing-pattern),
          last-seen: current-block
        })
      (map-set suspicious-patterns pattern-hash {
        pattern-type: pattern-type,
        occurrence-count: u1,
        first-seen: current-block,
        last-seen: current-block
      })
    )
    (ok true)
  )
)

;; read only functions

;; Get fraud report for a claim
(define-read-only (get-fraud-report (claim-id uint))
  (map-get? fraud-reports claim-id)
)

;; Get claimant history
(define-read-only (get-claimant-history (claimant principal))
  (map-get? claimant-history claimant)
)

;; Get suspicious pattern info
(define-read-only (get-suspicious-pattern (pattern-hash (buff 20)))
  (map-get? suspicious-patterns pattern-hash)
)

;; Get system statistics
(define-read-only (get-system-stats)
  {
    total-claims-analyzed: (var-get total-claims-analyzed),
    total-fraud-flags: (var-get total-fraud-flags),
    fraud-detection-rate: (if (> (var-get total-claims-analyzed) u0)
                           (/ (* (var-get total-fraud-flags) u100) (var-get total-claims-analyzed))
                           u0)
  }
)

;; Check if claimant is high risk
(define-read-only (is-high-risk-claimant (claimant principal))
  (match (map-get? claimant-history claimant)
    history (>= (get fraud-score history) u50)
    false
  )
)

;; private functions

;; Calculate pattern-based fraud score
(define-private (calculate-pattern-score (claimant principal) (amount uint))
  (let (
    (history (map-get? claimant-history claimant))
  )
    (match history
      existing-history
        (let (
          (avg-amount (if (> (get total-claims existing-history) u0)
                        (/ (get total-amount existing-history) (get total-claims existing-history))
                        u0))
          (amount-deviation (if (and (> avg-amount u0) (> amount (* avg-amount u5)))
                             u15
                             u0))
        )
          amount-deviation
        )
      u0
    )
  )
)

;; Determine risk level based on fraud score
(define-private (determine-risk-level (fraud-score uint))
  (if (>= fraud-score u75)
    RISK-CRITICAL
    (if (>= fraud-score u50)
      RISK-HIGH
      (if (>= fraud-score u25)
        RISK-MEDIUM
        RISK-LOW
      )
    )
  )
)

;; Generate fraud flags based on analysis
(define-private (generate-fraud-flags (claims-this-week uint) (amount uint) (flagged-count uint))
  (let (
    (flags (list))
  )
    (if (> claims-this-week MAX-CLAIMS-PER-WEEK)
      (unwrap-panic (as-max-len? (append flags "High frequency claims") u10))
      (if (> amount HIGH-AMOUNT-THRESHOLD)
        (unwrap-panic (as-max-len? (append flags "Large claim amount") u10))
        (if (> flagged-count u0)
          (unwrap-panic (as-max-len? (append flags "Previous fraud flags") u10))
          flags
        )
      )
    )
  )
)
