# -*- coding: utf-8 -*-
"""使用 Python 纯标准库生成 OTP Guard 扩展的 PNG 图标（16x16 / 48x48 / 128x128）。"""

import math
import os
import struct
import zlib


def clamp(val, lo, hi):
    return lo if val < lo else (hi if val > hi else val)


def lerp(a, b, t):
    return a + (b - a) * t


def dist_point_to_segment(px, py, ax, ay, bx, by):
    """计算点 (px, py) 到线段 AB 的最短欧氏距离。"""
    abx = bx - ax
    aby = by - ay
    apx = px - ax
    apy = py - ay
    ab_len_sq = abx * abx + aby * aby
    if ab_len_sq == 0.0:
        return math.hypot(apx, apy)
    t = clamp((apx * abx + apy * aby) / ab_len_sq, 0.0, 1.0)
    cx = ax + t * abx
    cy = ay + t * aby
    return math.hypot(px - cx, py - cy)


def build_shield_polygon():
    """构建归一化坐标系 [-1, 1]^2 下的平滑对称盾牌多边形顶点（顺时针）。"""
    pts = []
    # 顶部圆拱：从左上到右上
    steps_top = 14
    for i in range(steps_top + 1):
        u = -1.0 + 2.0 * i / steps_top
        x = 0.68 * u
        # 中央最高点在 y = -0.80，左右肩部略低至 -0.71
        y = -0.80 + 0.09 * (u * u)
        pts.append((x, y))

    # 右侧平滑收窄至底部尖端
    steps_side = 24
    for i in range(1, steps_side + 1):
        t = i / steps_side
        y = lerp(-0.71, 0.82, t)
        if t < 0.35:
            # 上半段微收
            st = t / 0.35
            x = lerp(0.68, 0.63, st * st * 0.5 + st * 0.5)
        else:
            # 下半段按平滑曲线收拢至底部圆润尖端
            st = (t - 0.35) / 0.65
            x = 0.63 * math.pow(max(0.0, 1.0 - math.pow(st, 1.45)), 0.72)
        pts.append((x, y))

    # 左侧对称向上回到左上
    for i in range(steps_side - 1, 0, -1):
        t = i / steps_side
        y = lerp(-0.71, 0.82, t)
        if t < 0.35:
            st = t / 0.35
            x = -lerp(0.68, 0.63, st * st * 0.5 + st * 0.5)
        else:
            st = (t - 0.35) / 0.65
            x = -0.63 * math.pow(max(0.0, 1.0 - math.pow(st, 1.45)), 0.72)
        pts.append((x, y))

    return pts


SHIELD_POLY = build_shield_polygon()


def sd_polygon(px, py, poly):
    """计算点到闭合多边形的有符号距离：内部为负，外部为正。"""
    n = len(poly)
    min_dist_sq = float("inf")
    inside = False

    j = n - 1
    for i in range(n):
        ax, ay = poly[i]
        bx, by = poly[j]

        # 射线法判断内外
        if ((ay > py) != (by > py)) and (
            px < (bx - ax) * (py - ay) / (by - ay + 1e-18) + ax
        ):
            inside = not inside

        # 点到线段距离平方
        abx = bx - ax
        aby = by - ay
        apx = px - ax
        apy = py - ay
        ab_len_sq = abx * abx + aby * aby
        if ab_len_sq > 0.0:
            t = clamp((apx * abx + apy * aby) / ab_len_sq, 0.0, 1.0)
            dx = apx - t * abx
            dy = apy - t * aby
            d_sq = dx * dx + dy * dy
        else:
            d_sq = apx * apx + apy * apy
        if d_sq < min_dist_sq:
            min_dist_sq = d_sq
        j = i

    d = math.sqrt(min_dist_sq)
    return -d if inside else d


def sample_pixel(nx, ny, pixel_step):
    """返回归一化坐标 (nx, ny) 处的预乘或独立 RGBA (0..1)。"""
    # 轻微向外圆角膨胀 0.06，使顶角与底尖更圆润
    sd_shield = sd_polygon(nx, ny, SHIELD_POLY) - 0.065

    # 软阴影（向下方偏移少许，增强层次感）
    sd_shadow = sd_polygon(nx, ny - 0.055, SHIELD_POLY) - 0.065
    shadow_alpha = clamp(0.5 - sd_shadow / (pixel_step * 2.2), 0.0, 1.0) * 0.22

    # 盾牌主体抗锯齿遮罩
    shield_alpha = clamp(0.5 - sd_shield / (pixel_step * 1.15), 0.0, 1.0)

    if shield_alpha <= 0.0 and shadow_alpha <= 0.0:
        return 0.0, 0.0, 0.0, 0.0

    # 盾牌渐变色：左上 #22c55e (34, 197, 94) -> 右下 #15803d (21, 128, 61)
    grad_t = clamp((nx + ny + 1.4) / 2.8, 0.0, 1.0)
    r = lerp(34.0, 21.0, grad_t) / 255.0
    g = lerp(197.0, 128.0, grad_t) / 255.0
    b = lerp(94.0, 61.0, grad_t) / 255.0

    # 顶部微微高光 + 内描边（距边界 0..0.065 内加淡亮边）
    if -0.068 < sd_shield <= 0.0:
        rim_t = 1.0 - abs(sd_shield + 0.034) / 0.034
        rim_strength = clamp(rim_t, 0.0, 1.0) * 0.28
        r = lerp(r, 187.0 / 255.0, rim_strength)
        g = lerp(g, 247.0 / 255.0, rim_strength)
        b = lerp(b, 208.0 / 255.0, rim_strength)

    # 白色高清晰度对勾图形（两段圆头折线）
    d1 = dist_point_to_segment(nx, ny, -0.32, 0.02, -0.08, 0.27)
    d2 = dist_point_to_segment(nx, ny, -0.08, 0.27, 0.36, -0.24)
    d_check = min(d1, d2)
    stroke_radius = 0.105
    check_alpha = clamp(
        0.5 - (d_check - stroke_radius) / (pixel_step * 1.1), 0.0, 1.0
    )

    if check_alpha > 0.0 and shield_alpha > 0.0:
        r = lerp(r, 1.0, check_alpha)
        g = lerp(g, 1.0, check_alpha)
        b = lerp(b, 1.0, check_alpha)

    # 合成盾牌与底部软阴影（使用标准 Porter-Duff Over）
    # 背景层是阴影 (0, 0, 0, shadow_alpha)，前景层是盾牌 (r, g, b, shield_alpha)
    out_a = shield_alpha + shadow_alpha * (1.0 - shield_alpha)
    if out_a <= 1e-6:
        return 0.0, 0.0, 0.0, 0.0

    # 阴影颜色为深绿黑 (10, 40, 20)
    sr, sg, sb = 10.0 / 255.0, 40.0 / 255.0, 20.0 / 255.0
    out_r = (r * shield_alpha + sr * shadow_alpha * (1.0 - shield_alpha)) / out_a
    out_g = (g * shield_alpha + sg * shadow_alpha * (1.0 - shield_alpha)) / out_a
    out_b = (b * shield_alpha + sb * shadow_alpha * (1.0 - shield_alpha)) / out_a

    return out_r, out_g, out_b, out_a


def render_icon(size):
    """使用 3x3 像素内超采样渲染指定尺寸的 RGBA 字节数组。"""
    pixel_step = 2.0 / size
    ss = 3
    rows = bytearray()

    for py in range(size):
        rows.append(0)  # PNG 过滤类型 0 (None)
        for px in range(size):
            acc_r = acc_g = acc_b = acc_a = 0.0
            for sy in range(ss):
                for sx in range(ss):
                    ux = px + (sx + 0.5) / ss
                    uy = py + (sy + 0.5) / ss
                    nx = ux / size * 2.0 - 1.0
                    ny = uy / size * 2.0 - 1.0
                    r, g, b, a = sample_pixel(nx, ny, pixel_step)
                    acc_r += r * a
                    acc_g += g * a
                    acc_b += b * a
                    acc_a += a
            inv_n = 1.0 / (ss * ss)
            avg_a = acc_a * inv_n
            if avg_a > 1e-6:
                fin_r = clamp((acc_r * inv_n) / avg_a, 0.0, 1.0)
                fin_g = clamp((acc_g * inv_n) / avg_a, 0.0, 1.0)
                fin_b = clamp((acc_b * inv_n) / avg_a, 0.0, 1.0)
            else:
                fin_r = fin_g = fin_b = 0.0
                avg_a = 0.0

            rows.append(int(round(fin_r * 255)))
            rows.append(int(round(fin_g * 255)))
            rows.append(int(round(fin_b * 255)))
            rows.append(int(round(clamp(avg_a, 0.0, 1.0) * 255)))

    return bytes(rows)


def make_png_chunk(chunk_type, data):
    chunk = chunk_type + data
    crc = zlib.crc32(chunk) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk + struct.pack(">I", crc)


def write_png(filepath, size, raw_scanlines):
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)  # 8-bit RGBA
    idat = zlib.compress(raw_scanlines, level=9)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + make_png_chunk(b"IHDR", ihdr)
        + make_png_chunk(b"IDAT", idat)
        + make_png_chunk(b"IEND", b"")
    )
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "wb") as f:
        f.write(png_bytes)


def main():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    icons_dir = os.path.join(base_dir, "icons")
    for size in (16, 48, 128):
        out_path = os.path.join(icons_dir, f"icon{size}.png")
        scanlines = render_icon(size)
        write_png(out_path, size, scanlines)
        print(f"已生成图标: {out_path} ({size}x{size})")


if __name__ == "__main__":
    main()
