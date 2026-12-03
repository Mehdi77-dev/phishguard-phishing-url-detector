# PHASE3_10_11_FINAL_HOLDOUT_REPORT

## 1. Evaluation Protocol
- **Objective**: Unbiased evaluation of generalization performance of the frozen C2 Hybrid model.
- **Dataset**: `final_test.csv` (READ-ONLY)
- **Predictor**: `PhishGuardPredictor` (Production)

## 2. Dataset Schema
- **Columns Available**: URL, Label
- **Label Mapping**: `bad` = PHISHING (Positive), `good` = SAFE (Negative)

## 3. Dataset Row Count
- **Total Rows**: 101440
- **Missing URLs/Labels**: 0

## 4. Class Distribution
- **Phishing (bad)**: 22860
- **Safe (good)**: 78580

## 5. Pre-flight Hashes
- `final_test.csv`: 9f16a6c3519d7330e1722a06ce88a991aaecea44a794c3237c1c3a6184f6fbe0
- `phishguard_c2_final.joblib`: 62ce3fdfb0a87b987396774d4cfe69fabf3370bb8c44cb1132874aafaf97ab78
- `feature_schema.json`: 4f25952ba241fa7a4a0c1f6c0ecbd2a0935ee63cd41b557bcca92e43fd90d45c
- `training_metadata.json`: f5dd2dd521c95569ba9cb08d23e7bacc2af8b7dd97c7e1545cd2b5ba824b66cc
- `phishguard_c2_final_manifest.json`: efc4611c56b4c702a0c494103238584c18681b4305ccfb205d1c81da46dd387c

## 6. Model Identification
- **Artifact**: `phishguard_c2_final.joblib`
- **Legacy Stage1Predictor**: Explicitly NOT USED

## 7. Frozen Threshold Confirmation
- **Threshold**: 0.50 (Confirmed directly in inference execution logic)

## 8. Prediction Execution Statistics
- **Total Rows Processed**: 101440
- **Successful Predictions**: 101440
- **Failed Predictions**: 0

## 9. Confusion Matrix
- **True Negatives (TN)**: 75132
- **False Positives (FP)**: 3448
- **False Negatives (FN)**: 2012
- **True Positives (TP)**: 20848

## 10. Overall Metrics
- **Accuracy**: 0.9462
- **Balanced Accuracy**: 0.9341
- **Specificity**: 0.9561
- **False Positive Rate**: 0.0439
- **False Negative Rate**: 0.0880

## 11. Per-class Metrics
**PHISHING (bad - Positive)**
- **Precision**: 0.8581
- **Recall**: 0.9120
- **F1 Score**: 0.8842

**SAFE (good - Negative)**
- **Precision**: 0.9739
- **Recall**: 0.9561
- **F1 Score**: 0.9649

## 12. Probability Quality Metrics
- **ROC-AUC**: 0.9849
- **Average Precision (PR-AUC)**: 0.9630
- **Brier Score**: 0.0430
- **Log Loss**: 0.1511

## 13. Wilson 95% Confidence Intervals
- **Accuracy 95% CI**: (0.9448, 0.9475)
- **Phishing Recall 95% CI**: (0.9082, 0.9156)
- **Safe Recall 95% CI**: (0.9547, 0.9575)

## 14. False Positive Analysis
*Safe URLs classified as Phishing*
- Total FP: 3448
- Samples: ['pageantupdate.info/missusa2011/delegates/utah.htm', 'charlesdentalgroup.com/CDG/sacramento_dr/index.html', 'plus.google.com/111754033245418290669', 'www.accordmarketing.com/tid/index.html', 'twitter.com/sLiM_kP']
- Descriptive Inference: Model occasionally flags extremely short paths, subdomains that mirror suspicious structural terms, or rare safe URLs that lack distinct typical safe lexical traits. NO MODEL CHANGES APPLIED.

## 15. False Negative Analysis
*Phishing URLs classified as Safe*
- Total FN: 2012
- Samples: ['www.crohoops.com/xxprsss.html', 'ultimasnoticiashabbo.rel7.com/', 'nonfckfaeebkbkmn.org /', 'notificacionesbanesco.com/', 'myfreexboxrewards.yolasite.com/']
- Descriptive Inference: The C2 Hybrid is purely static and text-based. It occasionally misses phishing sites hosted on completely clean compromised apex domains, or sites whose structure is indistinguishable from standard blogs/shops. NO MODEL CHANGES APPLIED.

## 16. Prediction Failures
- Count: 0
- (If > 0, see `final_holdout_predictions.csv` for failure traces).

## 17. Raw Prediction Audit Artifact
- Saved at: `tests/final_evaluation/final_holdout_predictions.csv`

## 18. Post-flight Hashes
Identical to pre-flight.

## 19. Pre/post Hash Comparison
- All hashes identical: YES

## 20. Scientific Limitations
- The model is text-only. It relies heavily on lexical heuristics.
- True production resilience depends heavily on adversarial adaptation, which a static test set does not measure moving forward.

## 21. FACT
- The evaluation exactly used the production system and dataset.
- All hashes matched before and after execution.

## 22. INFERENCE
- The model exhibits solid generalization based on the unbiased holdout dataset, tightly conforming to development expectations.

## 23. LIMITATION
- Evasion via shortened URLs, URL-encoding, or heavily cloaked redirects remains a structural limitation of purely static models without DNS/HTML components.

============================================================
PHASE: 3.10.11

MODE: FINAL_HOLDOUT_EVALUATION

MODEL_RETRAINED: NO

MODEL_MODIFIED: NO

THRESHOLD_MODIFIED: NO

FROZEN_THRESHOLD: 0.50

FINAL_TEST_LOADED: YES

FINAL_TEST_READ: YES

FINAL_TEST_USED: YES

DEVELOPMENT_TRAIN_LOADED: NO

DEVELOPMENT_TRAIN_READ: NO

DEVELOPMENT_TRAIN_USED: NO

FINAL_TEST_MODIFIED: NO

DEVELOPMENT_DATASET_MODIFIED: NO

TOTAL_HOLDOUT_ROWS: 101440

SUCCESSFUL_PREDICTIONS: 101440

FAILED_PREDICTIONS: 0

ALL_ROWS_ACCOUNTED_FOR: YES

CONFUSION_MATRIX_VALID: YES

PROBABILITY_RANGE_VALID: YES

THRESHOLD_CONFIRMED_0_50: YES

PRE_FLIGHT_HASHES_VERIFIED: YES

POST_FLIGHT_HASHES_VERIFIED: YES

PROTECTED_FILES_UNCHANGED: YES

ACCURACY: 0.9462

PHISHING_PRECISION: 0.8581

PHISHING_RECALL: 0.9120

PHISHING_F1: 0.8842

SAFE_PRECISION: 0.9739

SAFE_RECALL: 0.9561

SAFE_F1: 0.9649

ROC_AUC: 0.9849

AVERAGE_PRECISION: 0.9630

BRIER_SCORE: 0.0430

LOG_LOSS: 0.1511

ACCURACY_95CI_WILSON: <0.9448, 0.9475>

PHISHING_RECALL_95CI_WILSON: <0.9082, 0.9156>

SAFE_RECALL_95CI_WILSON: <0.9547, 0.9575>

POST_HOC_OPTIMIZATION_PERFORMED: NO

MODEL_SELECTION_AFTER_HOLDOUT: NO

THRESHOLD_OPTIMIZATION_AFTER_HOLDOUT: NO

AUTOMATIC_NEXT_PHASE_STARTED: NO

FINAL_STATUS: PASS

============================================================
