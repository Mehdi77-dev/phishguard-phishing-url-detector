# Configuration for Runtime Deep Analysis

# ML Official Configuration
ML_THRESHOLD = 0.50

# Uncertainty Margin (INITIAL_ENGINEERING_CONFIGURATION)
# NOT_SCIENTIFICALLY_OPTIMIZED
# NOT_VALIDATED_ON_FINAL_TEST
# NOT_A_PERFORMANCE_OPTIMUM
UNCERTAINTY_MARGIN = 0.15

def is_uncertain(probability: float) -> bool:
    distance_from_threshold = round(abs(probability - ML_THRESHOLD), 4)
    return distance_from_threshold <= UNCERTAINTY_MARGIN

# Feature toggles
ENABLE_DNS_VERIFICATION = True
ENABLE_RDAP_VERIFICATION = True
