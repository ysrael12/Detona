use color_eyre::Result;
use detona::interface_selector::InterfaceSelector;
use detona::programs::list_interfaces;
use detona::tcp_sniffer::run_sniffer;

fn main() -> Result<()> {
    color_eyre::install()?;

    let interfaces = list_interfaces()?;

    let mut terminal = ratatui::init();
    let selection = InterfaceSelector::new(interfaces).run(&mut terminal);
    ratatui::restore();

    let Some(interface) = selection? else {
        println!("Selection cancelled.");
        return Ok(());
    };

    println!("Selected interface: {interface}");
    run_sniffer(&interface)?;

    Ok(())
}
