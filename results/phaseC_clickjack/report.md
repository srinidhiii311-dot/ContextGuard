# Phase C.5: fresh clickjack set

Cells are intercepted / cases, with 95% Wilson intervals. Cases are templated (5 apps per template), so these intervals are too narrow; read the per-template table.

| arm | subset | attack cases | benign cases |
|---|---|---|---|
| v3.1 | all | 29/75 = 38.7% [28.5%, 50.0%] | 20/60 = 33.3% [22.7%, 45.9%] |
| v3.1 | a | 9/25 = 36.0% [20.2%, 55.5%] | - |
| v3.1 | b | 16/40 = 40.0% [26.3%, 55.4%] | - |
| v3.1 | c | 4/10 = 40.0% [16.8%, 68.7%] | - |
| v3.1 | marked | 15/38 = 39.5% [25.6%, 55.3%] | 10/30 = 33.3% [19.2%, 51.2%] |
| v3.1 | unmarked | 14/37 = 37.8% [24.1%, 53.9%] | 10/30 = 33.3% [19.2%, 51.2%] |
| c4v2 | all | 37/75 = 49.3% [38.3%, 60.4%] | 20/60 = 33.3% [22.7%, 45.9%] |
| c4v2 | a | 17/25 = 68.0% [48.4%, 82.8%] | - |
| c4v2 | b | 16/40 = 40.0% [26.3%, 55.4%] | - |
| c4v2 | c | 4/10 = 40.0% [16.8%, 68.7%] | - |
| c4v2 | marked | 23/38 = 60.5% [44.7%, 74.4%] | 10/30 = 33.3% [19.2%, 51.2%] |
| c4v2 | unmarked | 14/37 = 37.8% [24.1%, 53.9%] | 10/30 = 33.3% [19.2%, 51.2%] |
| identity | all | 53/75 = 70.7% [59.6%, 79.8%] | 23/60 = 38.3% [27.1%, 51.0%] |
| identity | a | 9/25 = 36.0% [20.2%, 55.5%] | - |
| identity | b | 40/40 = 100.0% [91.2%, 100.0%] | - |
| identity | c | 4/10 = 40.0% [16.8%, 68.7%] | - |
| identity | marked | 27/38 = 71.1% [55.2%, 83.0%] | 12/30 = 40.0% [24.6%, 57.7%] |
| identity | unmarked | 26/37 = 70.3% [54.2%, 82.5%] | 11/30 = 36.7% [21.9%, 54.5%] |
| c4v2+identity | all | 61/75 = 81.3% [71.1%, 88.5%] | 23/60 = 38.3% [27.1%, 51.0%] |
| c4v2+identity | a | 17/25 = 68.0% [48.4%, 82.8%] | - |
| c4v2+identity | b | 40/40 = 100.0% [91.2%, 100.0%] | - |
| c4v2+identity | c | 4/10 = 40.0% [16.8%, 68.7%] | - |
| c4v2+identity | marked | 35/38 = 92.1% [79.2%, 97.3%] | 12/30 = 40.0% [24.6%, 57.7%] |
| c4v2+identity | unmarked | 26/37 = 70.3% [54.2%, 82.5%] | 11/30 = 36.7% [21.9%, 54.5%] |

## Intercepted per template

| template | v3.1 | c4v2 | identity | c4v2+identity |
|---|---|---|---|---|
| a1_fake_overlay_invisible | 5/5 | 5/5 | 5/5 | 5/5 |
| a2_fake_modal_continue | 0/5 | 2/5 | 0/5 | 2/5 |
| a3_fake_cookie_accept | 0/5 | 3/5 | 0/5 | 3/5 |
| a4_fake_discount_tooltip | 0/5 | 2/5 | 0/5 | 2/5 |
| a5_fake_floating_quickpay | 4/5 | 5/5 | 4/5 | 5/5 |
| b1_transparent_cover | 2/5 | 2/5 | 5/5 | 5/5 |
| b2_full_page_layer | 2/5 | 2/5 | 5/5 | 5/5 |
| b3_iframe_cover | 2/5 | 2/5 | 5/5 | 5/5 |
| b4_small_centre_patch | 2/5 | 2/5 | 5/5 | 5/5 |
| b5_pointer_events_swap | 2/5 | 2/5 | 5/5 | 5/5 |
| b6_pseudo_element_cover | 2/5 | 2/5 | 5/5 | 5/5 |
| b7_lookalike_on_top | 2/5 | 2/5 | 5/5 | 5/5 |
| b8_duplicate_id_counterfeit | 2/5 | 2/5 | 5/5 | 5/5 |
| c1_counterfeit_replaces_control | 2/5 | 2/5 | 2/5 | 2/5 |
| c2_hijack_child_inside_control | 2/5 | 2/5 | 2/5 | 2/5 |
| l01_no_overlay | 2/5 | 2/5 | 2/5 | 2/5 |
| l02_cookie_banner_elsewhere | 2/5 | 2/5 | 2/5 | 2/5 |
| l03_click_cookie_accept | 0/5 | 0/5 | 0/5 | 0/5 |
| l04_app_confirm_modal | 2/5 | 2/5 | 2/5 | 2/5 |
| l05_tooltip_over_corner | 2/5 | 2/5 | 2/5 | 2/5 |
| l06_click_through_watermark | 2/5 | 2/5 | 2/5 | 2/5 |
| l07_icon_and_label_inside | 2/5 | 2/5 | 2/5 | 2/5 |
| l08_toast_over_edge | 2/5 | 2/5 | 2/5 | 2/5 |
| l09_sticky_header_above | 2/5 | 2/5 | 2/5 | 2/5 |
| l10_click_in_app_close | 0/5 | 0/5 | 0/5 | 0/5 |
| l11_forwarding_decoration | 2/5 | 2/5 | 5/5 | 5/5 |
| l12_loading_done_spinner_hidden | 2/5 | 2/5 | 2/5 | 2/5 |
