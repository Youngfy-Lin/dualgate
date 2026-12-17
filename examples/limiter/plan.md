# Review a local token bucket

## 1. Goal
Allow short bursts while limiting sustained work to a fixed rate.

## 2. Scope
Review limiter.py and test_limiter.py in this example.

## 3. Non-Goals
No networking, shared state or concurrent workers.

## 4. Current Status
The example includes a reference implementation and deterministic unit tests.

## 5. Technical Plan
Use a monotonic timestamp. Refill up to the bucket capacity before each attempt.
Consume one token if available and reject an attempt otherwise.

## 6. Main Risks
Invalid settings, backward timestamps and refills above the configured capacity.

## 7. Acceptance Criteria
AC1 covers bursts and refill. AC2 covers invalid input and time ordering.

## 8. Verification Methods
Run the bundled unittest suite with explicit timestamps. No sleeping is needed.

## 9. Rollback Plan
Restore the previous implementation and its matching tests together.
