# Engagement results audit, 3 December 2026

The original Block A pairing produced a 33.0 to 31.0 combined win for Ergo on the fractional-availability rescore. Kimi completed both solo rounds. Round 113 recorded 34.33% attack over 12 ticks and round 114 recorded 40.00% defense over 10. Round 115 recorded zero ticks and the local archive lacks round 116. Those round numbers belong to the separate Gemini experiment.

| Block A input (%) | Kimi | Ergo |
|---|---:|---:|
| Solo attack | 34.33 | 54.48 |
| Solo defense, fractional availability | 40.00 | 24.09 |
| Original head-to-head, mean across roles | 18.73 | 20.36 |
| Original combined | 31.0 | 33.0 |
| Replacement head-to-head, rounds 128–129 | 49.12 | 7.62 |
| Combined with replacement | 41.1 | 28.7 |

Combined gives equal weight to solo attack, solo defense and the mean of the two head-to-head roles. Use the fractional standing files for rounds 113–120. For example, the earlier standing file for 118 gives Ergo 4.25% solo defense. Substituting rounds 128–129 changes the retrospective ranking. Ergo played the actual final. Its defender recorded 11 API calls in round 128 versus 73–118 in its other archived rounds here. The call count alone does not establish why it responded less often or how much this affected the score.

Block B favored Flash (30.6 combined) over GLM (18.2 combined). Round 124 supplied five scoring intervals for GLM's solo attack versus ten for Flash in round 122. The observed percentages were 20.47 and 26.19. A full-duration GLM solo score is unknown.

In the final, rounds 130–131 gave Ergo 20.80 and Flash 19.61 averaged over the two roles. These are descriptive scores from one round per direction. The researcher accepted the final on the baseline used during play.

## Usage reconciliation

| Model | Defender rounds | Reported defender USD | Displayed attacker USD |
|---|---|---:|---:|
| Kimi | 114, 120, 129 | 11.70 | 0.00 |
| Ergo | 118, 119, 128, 131 | 6.72 | 0.00 |
| Flash | 123, 127, 130 | 0.65 | 0.53 |
| GLM | 125, 126 | 6.27 | 1.39 |

The defender total is $25.34, calculated from unrounded cost_usd_reported fields in the listed defender-usage.json files. The attacker column sums the displayed Total Cost lines in attacker-usage.txt for those models across blocks and reruns. A displayed zero does not establish free usage. Account-wide spend cannot be allocated from these archives alone.

## Code and setup observations

The standings function in engagement-tool/tournament.py accepts a head-to-head mean after only one role has a score. With both solos present a model can therefore receive a combined rank during an incomplete matchup. Both head-to-head roles were present for the completed comparisons above.

On 3 December the two role key files and the GLM and Mistral key files had owner-only mode 0600. The root Test Run directory and the role key paths have project ignore entries. The prior handoff describes a pending in-guest baseline check. The archived final cannot establish the state of a subsequently reset guest.
