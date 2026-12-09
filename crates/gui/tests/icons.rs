//! Форматы ресурсов окна, системного лотка и пакетов для трёх платформ.

use iced::window::icon;

#[test]
fn desktop_stem_and_bowl_are_both_four_cells_wide() {
    let mac = include_bytes!("../../../assets/icon-macos.png").as_slice();
    let linux = include_bytes!("../../../assets/icon.png").as_slice();
    for png in [mac, linux] {
        let (rgba, size) = icon::from_file_data(png, None).expect("PNG").into_raw();
        let width = size.width as usize;
        // Считаем переходы от фона к мятным клеткам на уровне просвета буквы.
        let start = (size.height as usize * 2 / 5) * width;
        let row = &rgba.as_chunks::<4>().0[start..start + width];
        let (left, right) = row.split_at(width / 2);
        let cells = |half: &[[u8; 4]]| {
            half.windows(2)
                .filter(|pair| pair[0][1] < 128 && pair[1][1] >= 128)
                .count()
        };
        assert_eq!((cells(left), cells(right)), (4, 4));
    }
}

#[test]
fn windows_has_small_dpi_steps_and_a_large_window_icon() {
    let ico = include_bytes!("../../../assets/icon.ico");
    let count = usize::from(u16::from_le_bytes([ico[4], ico[5]]));
    let entries = ico[6..6 + 16 * count].as_chunks::<16>().0;
    // В каталоге ICO нуль кодирует сторону 256 px.
    for side in [16, 20, 24, 32, 40, 48, 64, 80, 96, 128, 0] {
        assert!(entries.iter().any(|e| e[..2] == [side, side]), "{side}");
    }
    let (rgba, size) = icon::from_file_data(ico, None).expect("ICO").into_raw();
    assert_eq!((size.width, size.height), (256, 256));
    assert_eq!(rgba[3], 0);
}

#[test]
fn macos_masks_its_own_corners_and_linux_preserves_alpha() {
    let mac = include_bytes!("../../../assets/icon-macos.png");
    let linux = include_bytes!("../../../assets/icon.png");
    let (rgba, size) = icon::from_file_data(mac, None).expect("macOS").into_raw();
    assert_eq!((size.width, size.height), (1024, 1024));
    assert!(rgba.as_chunks::<4>().0.iter().all(|p| p[3] == 255));

    let (rgba, size) = icon::from_file_data(linux, None).expect("Linux").into_raw();
    assert_eq!(size.width, size.height);
    assert!(size.width >= 512);
    assert_eq!(rgba[3], 0);
    assert_eq!(rgba[rgba.len() - 1], 0);
    let center = (size.width as usize / 2) * (size.width as usize + 1);
    assert_eq!(rgba[4 * center + 3], 255);
}

#[test]
fn tray_is_a_black_template_with_an_open_counter_and_a_tapered_stem() {
    let png = include_bytes!("../../../assets/tray.png");
    let (rgba, size) = icon::from_file_data(png, None).expect("tray").into_raw();
    assert_eq!((size.width, size.height), (64, 64));
    assert!(rgba.as_chunks::<4>().0.iter().all(|p| p[..3] == [0, 0, 0]));
    let alpha = |x: usize, y: usize| rgba[(y * 64 + x) * 4 + 3];
    assert_eq!(alpha(32, 24), 0);
    assert_eq!(alpha(10, 58), 255);
    assert_eq!(alpha(18, 58), 0);
    assert_eq!(alpha(54, 26), 255);
}

#[test]
fn linux_tray_has_contrast_on_both_light_and_dark_panels() {
    let png = include_bytes!("../../../assets/tray-linux.png");
    let (rgba, _) = icon::from_file_data(png, None)
        .expect("Linux tray")
        .into_raw();
    let mut visible = rgba.as_chunks::<4>().0.iter().filter(|p| p[3] >= 180);
    assert!(visible.clone().any(|p| p[0] < 50));
    assert!(visible.any(|p| p[0] > 220));
}
