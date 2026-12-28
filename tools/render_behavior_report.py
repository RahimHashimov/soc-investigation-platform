# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Render a publication-safe chart from the sanitized behavioral evaluation JSON."""
import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import PercentFormatter


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    r = json.loads(args.json.read_text())
    p, o, data = r["partitions"], r["observed"], r["input_audit"]["data"]

    plt.rcParams.update({"font.family":"DejaVu Sans", "font.size":11,
                         "axes.spines.top":False, "axes.spines.right":False,
                         "axes.labelcolor":"#314459","xtick.color":"#314459","ytick.color":"#314459"})
    navy, blue, teal, amber, ink = "#16334c", "#3273bb", "#16897f", "#b8792b", "#142b40"
    fig = plt.figure(figsize=(13.5,7), facecolor="#f6f8fb")
    grid = fig.add_gridspec(2, 2, height_ratios=[0.78,1.4], left=.17,right=.96,top=.77,bottom=.15,
                           hspace=.70,wspace=.48)
    fig.text(.08,.94,"Behavioral anomaly detection",fontsize=25,fontweight="bold",color=ink)
    fig.text(.08,.885,f"{data['rows']:,} entity-hours  •  {data['observed_hour_bins']} hourly bins  •  {data['entities']} entities",
             fontsize=12,color="#526779")
    ax=fig.add_subplot(grid[0,:]);ax.set_facecolor("#f6f8fb")
    counts=[p["train_rows"],p["calibration_rows"],p["test_rows"]]
    colors=[navy,amber,teal];labels=["Fit","Calibration","Temporal test"]
    left=0
    for label,count,color in zip(labels,counts,colors):
        ax.barh([0],count,left=left,height=.52,color=color)
        ax.text(left+count/2,0,f"{label}\n{count:,}",color="white",ha="center",va="center",fontweight="bold")
        left+=count
    ax.set_xlim(0,sum(counts));ax.set_ylim(-.5,.5);ax.axis("off")
    ax.set_title("Chronological partition  |  entire hours stay together",loc="left",color=ink,fontweight="bold",pad=6)
    ax=fig.add_subplot(grid[1,0]);ax.set_facecolor("#f6f8fb")
    rate=[o["model_alert_fraction"],o["baseline_alert_fraction"]]
    bars=ax.barh(["Isolation Forest","Median deviation"],rate,color=[blue,teal],height=.42)
    ax.invert_yaxis();ax.xaxis.set_major_formatter(PercentFormatter(1));ax.set_xlim(0,max(max(rate)*1.48,.01))
    ax.grid(axis="x",alpha=.22);ax.set_axisbelow(True)
    for bar,rate,n in zip(bars,rate,[o["isol_forest_alert_rows"],o["robust_deviation_alert_rows"]]):
        ax.text(rate+0.001,bar.get_y()+bar.get_height()/2,f"{rate:.2%} ({n})",va="center",fontweight="bold",color=ink)
    ax.set_title("Alert rate on temporal holdout",loc="left",fontweight="bold",color=ink,pad=12)
    ax.set_xlabel(f"Share of {o['test_rows']:,} test entity-hours")
    ax=fig.add_subplot(grid[1,1]);ax.set_facecolor("#f6f8fb")
    unseen=o["test_rows_for_entities_unseen_in_fit"];known=o["test_rows"]-unseen
    unseen_flags=o["isolation_forest_flags_for_unseen_entities"];known_flags=o["isol_forest_alert_rows"]-unseen_flags
    rates=[known_flags/known if known else 0,unseen_flags/unseen if unseen else 0]
    bars=ax.barh(["Seen during fit","Unseen during fit"],rates,color=[teal,amber],height=.42)
    ax.invert_yaxis();ax.xaxis.set_major_formatter(PercentFormatter(1));ax.set_xlim(0,max(max(rates)*1.45,.05))
    ax.grid(axis="x",alpha=.22);ax.set_axisbelow(True)
    for bar,rate,n,d in zip(bars,rates,[known_flags,unseen_flags],[known,unseen]):
        ax.text(rate+0.009,bar.get_y()+bar.get_height()/2,f"{rate:.1%} ({n}/{d})",va="center",fontweight="bold",color=ink)
    ax.set_title("Isolation Forest: entity novelty",loc="left",fontweight="bold",color=ink,pad=12)
    ax.set_xlabel("Share of each test cohort flagged")
    fig.text(.08,.065,"Unlabeled telemetry: alerts are candidates for review, not confirmed attacks. Entity novelty is an observed confounder.",
             color="#526779",fontsize=10)
    args.out.parent.mkdir(parents=True,exist_ok=True)
    fig.savefig(args.out,dpi=160,facecolor=fig.get_facecolor())
    plt.close(fig)


if __name__=="__main__":
    main()
